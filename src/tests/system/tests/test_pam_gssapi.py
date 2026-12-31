"""
SSSD GSSAPI PAM authentication tests.

:requirement: pam_sss_gss
"""

from __future__ import annotations

import re
from tempfile import NamedTemporaryFile

import pytest
from sssd_test_framework.roles.client import Client
from sssd_test_framework.roles.kdc import KDC
from sssd_test_framework.roles.ldap import LDAP
from sssd_test_framework.topology import KnownTopology

PASSWORD = "Secret123"


SUDO_PAM_STACK = """
    auth     required pam_sss_gss.so debug
    account  required pam_permit.so
    session  required pam_permit.so
    """


def add_host_keytab(client: Client, kdc: KDC) -> None:
    """
    Create the host principal of the client and install its keytab.
    """
    service = f"host/{client.host.hostname}"
    kdc.principal(service).add(password=None)
    keytab = f"{kdc.fs.mktmpdir(mode='0700')}/host.keytab"
    kdc.kadmin(f"ktadd -k {keytab} {service}")
    with NamedTemporaryFile() as local:
        kdc.fs.download(keytab, local.name)
        client.fs.upload(local.name, "/etc/krb5.keytab", mode="0600")


def write_krb5_conf(client: Client, kdc: KDC, rules: list[str]) -> None:
    """
    Write krb5.conf with the given auth_to_local rules for the realm of the KDC.

    ``{realm}`` in a rule is replaced with the realm, escaped for use in a regular expression.
    """
    realm_pattern = re.escape(kdc.realm)
    lines = [
        "[libdefaults]",
        f"default_realm = {kdc.realm}",
        "dns_lookup_kdc = false",
        "dns_canonicalize_hostname = false",
        "rdns = false",
        'qualify_shortname = ""',
        "",
        "[realms]",
        f"{kdc.realm} = {{",
        f"  kdc = {kdc.host.hostname}:88",
    ]
    for rule in rules:
        lines.append("  auth_to_local = " + rule.replace("{realm}", realm_pattern))
    lines += [
        "  auth_to_local = DEFAULT",
        "}",
        "",
        "[domain_realm]",
        f"{client.host.hostname} = {kdc.realm}",
        "",
    ]
    client.fs.write("/etc/krb5.conf", "\n".join(lines), dedent=False)


def setup_local_gssapi(client: Client, kdc: KDC) -> None:
    """
    Local users, a test KDC and sudo that accepts only pam_sss_gss.so.
    """
    for name in ["alice", "username2"]:
        client.local.user(name).add(password=PASSWORD)

    for name in ["alice", "username2", "first.last", "username2/admin", "qualified", "elsewhere", "ghost"]:
        kdc.principal(name).add(password=PASSWORD)
    kdc.principal("nobody/admin").add(password=PASSWORD)

    add_host_keytab(client, kdc)

    write_krb5_conf(
        client,
        kdc,
        [
            r"RULE:[2:$1/$2@$0](^username2/admin@{realm}$)s/.*/username2/",
            r"RULE:[1:$1@$0](^first\.last@{realm}$)s/.*/username2/",
            r"RULE:[1:$1@$0](^qualified@{realm}$)s/.*/alice@local/",
            r"RULE:[1:$1@$0](^elsewhere@{realm}$)s/.*/alice@other/",
        ],
    )

    client.fs.write("/etc/pam.d/sudo", SUDO_PAM_STACK, dedent=True)
    client.fs.write("/etc/sudoers.d/gssapi-test", "alice, username2 ALL=(root) ALL\n", mode="0440")

    client.sssd.common.proxy("files", ["id"], domain="local")
    client.sssd.pam["pam_gssapi_services"] = "sudo"


def sudo_with_principal(client: Client, kdc: KDC, account: str, principal: str) -> bool:
    """
    Log in as the local account, get a ticket for the principal and try sudo.

    Fails the test if SSSD did not accept the ticket, so that a broken setup
    cannot look like a denied account.
    """
    # sudo -n can refuse before it calls the PAM authentication stack.
    command = 'kinit "$1" || exit 2\ntrap kdestroy EXIT\nsudo -k -S /usr/bin/true </dev/null'
    log_before = client.fs.read(client.sssd.logs.pam)
    result = client.host.conn.exec(
        ["runuser", "-u", account, "--", "bash", "-c", command, "bash", principal],
        input=PASSWORD + "\n",
        raise_on_error=False,
    )

    log = client.fs.read(client.sssd.logs.pam)
    assert log.startswith(log_before), "PAM log was truncated or rotated during the test"
    log = log[len(log_before):]
    assert f"Security context established with [{principal}@{kdc.realm}]" in log
    assert result.rc in (0, 1), result.stderr
    if result.rc == 0:
        assert "Authentication was successful." in log, result.stderr
    else:
        assert "Authentication failed." in log, result.stderr

    return result.rc == 0


@pytest.mark.importance("high")
@pytest.mark.topology(KnownTopology.Client)
@pytest.mark.ticket(gh=9855)
@pytest.mark.parametrize(
    "principal, account, allowed",
    [
        ("alice", "alice", True),
        ("username2", "username2", True),
        ("first.last", "username2", True),
        ("username2/admin", "username2", True),
        ("qualified", "alice", True),
        ("alice", "username2", False),
        ("first.last", "alice", False),
        ("qualified", "username2", False),
        ("elsewhere", "alice", False),
        ("nobody/admin", "alice", False),
        ("ghost", "alice", False),
    ],
)
def test_pam_gssapi__krb5_localname(client: Client, kdc: KDC, principal: str, account: str, allowed: bool):
    """
    :title: krb5_localname allows only the account that the principal maps to
    :setup:
        1. Add local users, which have no user principal name, and Kerberos principals
        2. Add auth_to_local rules to krb5.conf. Principal "qualified" maps to "alice@local",
           which is "alice" in the SSSD domain. Principal "elsewhere" maps to "alice@other"
        3. Set pam_gssapi_check_upn_method to krb5_localname and start SSSD
    :steps:
        1. Log in as @account, kinit as @principal and run sudo
    :expectedresults:
        1. sudo succeeds only if @principal maps to @account in the domain of @account
    :customerscenario: True
    """
    setup_local_gssapi(client, kdc)
    client.sssd.pam["pam_gssapi_check_upn_method"] = "krb5_localname"
    client.sssd.start()

    assert sudo_with_principal(client, kdc, account, principal) is allowed


@pytest.mark.importance("high")
@pytest.mark.topology(KnownTopology.Client)
def test_pam_gssapi__krb5_localname_ignores_k5login(client: Client, kdc: KDC):
    """
    :title: krb5_localname does not use the k5login file of the user
    :setup:
        1. Add local users and Kerberos principals
        2. Add principal "username2" to the k5login file of "alice"
        3. Set pam_gssapi_check_upn_method to krb5_localname and start SSSD
    :steps:
        1. Log in as "alice", kinit as "username2" and run sudo
    :expectedresults:
        1. sudo fails
    :customerscenario: False
    """
    setup_local_gssapi(client, kdc)
    client.fs.write("/home/alice/.k5login", f"username2@{kdc.realm}\n", user="alice", group="alice", mode="0644")

    # If sssd_pam cannot read the file, this test proves nothing. An unprivileged user can read
    # it, thus the SSSD service user can too.
    client.host.conn.run("chmod 0755 /home/alice && runuser -u nobody -- cat /home/alice/.k5login")
    client.sssd.pam["pam_gssapi_check_upn_method"] = "krb5_localname"
    client.sssd.start()

    assert not sudo_with_principal(client, kdc, "alice", "username2")


@pytest.mark.importance("medium")
@pytest.mark.topology(KnownTopology.Client)
@pytest.mark.parametrize(
    "pam_value, domain_value, allowed",
    [
        (None, None, False),
        ("provider_upn", None, False),
        ("krb5_localname", None, True),
        ("provider_upn", "krb5_localname", True),
        ("krb5_localname", "provider_upn", False),
    ],
)
def test_pam_gssapi__check_upn_method_precedence(
    client: Client, kdc: KDC, pam_value: str | None, domain_value: str | None, allowed: bool
):
    """
    :title: The domain value of pam_gssapi_check_upn_method overrides the pam value
    :setup:
        1. Add local user "alice", which has no user principal name
        2. Set pam_gssapi_check_upn_method to @pam_value in [pam]
        3. Set pam_gssapi_check_upn_method to @domain_value in the domain
        4. Start SSSD
    :steps:
        1. Log in as "alice", kinit as "alice" and run sudo
    :expectedresults:
        1. sudo succeeds only if the effective method is krb5_localname
    :customerscenario: False
    """
    setup_local_gssapi(client, kdc)
    if pam_value is not None:
        client.sssd.pam["pam_gssapi_check_upn_method"] = pam_value
    if domain_value is not None:
        client.sssd.domain["pam_gssapi_check_upn_method"] = domain_value
    client.sssd.start()

    assert sudo_with_principal(client, kdc, "alice", "alice") is allowed


@pytest.mark.importance("medium")
@pytest.mark.topology(KnownTopology.Client)
def test_pam_gssapi__disabled_check_ignores_method(client: Client, kdc: KDC):
    """
    :title: A disabled check of the principal does not use the method
    :setup:
        1. Add local users and Kerberos principals
        2. Set pam_gssapi_check_upn_method to krb5_localname in [pam]
        3. Set pam_gssapi_check_upn to false in the domain and start SSSD
    :steps:
        1. Log in as "alice", kinit as "username2" and run sudo
    :expectedresults:
        1. sudo succeeds, although "username2" does not map to "alice"
    :customerscenario: False
    """
    setup_local_gssapi(client, kdc)
    client.sssd.pam["pam_gssapi_check_upn_method"] = "krb5_localname"
    client.sssd.domain["pam_gssapi_check_upn"] = "false"
    client.sssd.start()

    assert sudo_with_principal(client, kdc, "alice", "username2")


@pytest.mark.importance("medium")
@pytest.mark.topology(KnownTopology.Client)
@pytest.mark.parametrize("section", ["pam", "domain"])
def test_pam_gssapi__unknown_check_upn_method_is_an_error(client: Client, kdc: KDC, section: str):
    """
    :title: An unknown value of pam_gssapi_check_upn_method is an error
    :setup:
        1. Add local users and Kerberos principals
        2. Set pam_gssapi_check_upn_method to "invalid" in @section
    :steps:
        1. Start SSSD
        2. Read the SSSD logs
    :expectedresults:
        1. SSSD does not start
        2. The log of the PAM responder, or the log of the monitor for the domain section, shows the value
    :customerscenario: False
    """
    setup_local_gssapi(client, kdc)
    if section == "pam":
        client.sssd.pam["pam_gssapi_check_upn_method"] = "invalid"
        log_file = client.sssd.logs.pam
        message = "Unknown value [invalid] for option pam_gssapi_check_upn_method"
    else:
        client.sssd.domain["pam_gssapi_check_upn_method"] = "invalid"
        log_file = client.sssd.logs.monitor
        message = "Invalid value [invalid] for [pam_gssapi_check_upn_method]"

    result = client.sssd.start(raise_on_error=False, check_config=False)

    assert result.rc != 0, "SSSD started with an unknown method"
    assert message in client.fs.read(log_file)


def setup_ldap_gssapi(client: Client, ldap: LDAP, kdc: KDC) -> None:
    """
    LDAP users "user-1" and "user-2", their principals and sudo that accepts only pam_sss_gss.so.

    The mail attribute of each user is its principal, so that the UPN lookup finds the user.
    """
    for name in ["user-1", "user-2"]:
        ldap.user(name).add(password=PASSWORD, email=f"{name}@{kdc.realm}")
        kdc.principal(name).add(password=PASSWORD)

    add_host_keytab(client, kdc)
    client.fs.write("/etc/pam.d/sudo", SUDO_PAM_STACK, dedent=True)
    client.fs.write("/etc/sudoers.d/gssapi-test", "ALL ALL=(root) ALL\n", mode="0440")

    client.sssd.common.krb5_auth(kdc)
    client.sssd.pam["pam_gssapi_services"] = "sudo"


@pytest.mark.importance("high")
@pytest.mark.topology(KnownTopology.LDAP_KRB5)
@pytest.mark.parametrize(
    "method, principal, allowed",
    [
        (None, "user-1", True),
        ("provider_upn", "user-1", True),
        (None, "user-2", False),
    ],
)
def test_pam_gssapi__provider_upn(
    client: Client, ldap: LDAP, kdc: KDC, method: str | None, principal: str, allowed: bool
):
    """
    :title: provider_upn allows only the account that owns the principal
    :setup:
        1. Add LDAP users "user-1" and "user-2", each with the mail attribute set to its principal
        2. Add the Kerberos principals and the host keytab
        3. Allow sudo to authenticate with pam_sss_gss.so
        4. Set pam_gssapi_check_upn_method to @method, or leave it unset, and start SSSD
    :steps:
        1. Run sudo as "user-1" with a ticket for @principal
    :expectedresults:
        1. sudo succeeds only if @principal belongs to "user-1"
    :customerscenario: False
    """
    setup_ldap_gssapi(client, ldap, kdc)
    if method is not None:
        client.sssd.pam["pam_gssapi_check_upn_method"] = method
    client.sssd.start()

    assert sudo_with_principal(client, kdc, "user-1", principal) is allowed


@pytest.mark.importance("high")
@pytest.mark.topology(KnownTopology.LDAP_KRB5)
@pytest.mark.ticket(gh=9855)
@pytest.mark.parametrize("fully_qualified", [False, True])
def test_pam_gssapi__krb5_localname_with_ldap_users(client: Client, ldap: LDAP, kdc: KDC, fully_qualified: bool):
    """
    :title: krb5_localname matches a mapped name with no domain part in the domain of the user
    :setup:
        1. Add LDAP users "user-1" and "user-2" and their Kerberos principals
        2. Set use_fully_qualified_names to @fully_qualified
        3. Set pam_gssapi_check_upn_method to krb5_localname and start SSSD
    :steps:
        1. Run sudo as "user-1" with a ticket for "user-1"
        2. Run sudo as "user-1" with a ticket for "user-2"
    :expectedresults:
        1. sudo succeeds, because the principal maps to "user-1", also when the domain requires fully qualified names
        2. sudo fails
    :customerscenario: True
    """
    setup_ldap_gssapi(client, ldap, kdc)
    client.sssd.domain["use_fully_qualified_names"] = str(fully_qualified)
    client.sssd.pam["pam_gssapi_check_upn_method"] = "krb5_localname"
    client.sssd.start()

    account = "user-1"
    if fully_qualified:
        account = f"user-1@{client.sssd.default_domain}"

    assert sudo_with_principal(client, kdc, account, "user-1")
    assert not sudo_with_principal(client, kdc, account, "user-2")


@pytest.mark.importance("high")
@pytest.mark.topology(KnownTopology.LDAP_KRB5)
@pytest.mark.ticket(gh=9855)
@pytest.mark.parametrize(
    "account, principal, allowed",
    [
        ("user-1", "user-1", True),
        ("user-1", "to-local", True),
        ("user-1", "to-ldap", False),
        ("user-1", "user-2", False),
        ("user-1@test", "user-1", True),
        ("user-1@test", "to-ldap", True),
        ("user-1@test", "to-local", False),
        ("user-1@test", "user-2", False),
    ],
)
def test_pam_gssapi__krb5_localname_with_domain_resolution_order(
    client: Client, ldap: LDAP, kdc: KDC, account: str, principal: str, allowed: bool
):
    """
    :title: krb5_localname compares the mapped name with the user that domain_resolution_order selects
    :setup:
        1. Add user "user-1" to LDAP domain "test" and to proxy domain "local", and add LDAP user "user-2"
        2. Add auth_to_local rules to krb5.conf. Principal "to-ldap" maps to "user-1@test" and
           principal "to-local" maps to "user-1@local"
        3. Set domain_resolution_order to "local, test", thus "user-1" is the user of domain "local"
        4. Set pam_gssapi_check_upn_method to krb5_localname and start SSSD
    :steps:
        1. Run sudo as @account with a ticket for @principal
    :expectedresults:
        1. sudo succeeds only if @principal maps to @account in the domain of @account. A mapped name
           with no domain part matches in the domain of @account
    :customerscenario: False
    """
    setup_ldap_gssapi(client, ldap, kdc)
    client.local.user("user-1").add(password=PASSWORD)
    for name in ["to-ldap", "to-local"]:
        kdc.principal(name).add(password=PASSWORD)

    write_krb5_conf(
        client,
        kdc,
        [
            r"RULE:[1:$1@$0](^to-ldap@{realm}$)s/.*/user-1@test/",
            r"RULE:[1:$1@$0](^to-local@{realm}$)s/.*/user-1@local/",
        ],
    )

    client.sssd.common.proxy("files", ["id"], domain="local")
    client.sssd.sssd["domain_resolution_order"] = "local, test"
    client.sssd.pam["pam_gssapi_check_upn_method"] = "krb5_localname"
    client.sssd.start()

    assert sudo_with_principal(client, kdc, account, principal) is allowed


@pytest.mark.importance("medium")
@pytest.mark.topology(KnownTopology.LDAP_KRB5)
@pytest.mark.parametrize(
    "case_sensitive, allowed",
    [
        ("true", False),
        ("false", True),
    ],
)
def test_pam_gssapi__krb5_localname_obeys_case_sensitive(
    client: Client, ldap: LDAP, kdc: KDC, case_sensitive: str, allowed: bool
):
    """
    :title: krb5_localname compares the mapped name with the case rules of the domain
    :setup:
        1. Add LDAP users "user-1" and "user-2" and their Kerberos principals
        2. Add an auth_to_local rule to krb5.conf. Principal "upper" maps to "USER-1"
        3. Set case_sensitive to @case_sensitive in the domain
        4. Set pam_gssapi_check_upn_method to krb5_localname and start SSSD
    :steps:
        1. Run sudo as "user-1" with a ticket for "upper"
        2. Run sudo as "user-1" with a ticket for "user-2"
    :expectedresults:
        1. sudo succeeds only if the domain is not case sensitive
        2. sudo fails
    :customerscenario: False
    """
    setup_ldap_gssapi(client, ldap, kdc)
    kdc.principal("upper").add(password=PASSWORD)
    write_krb5_conf(client, kdc, [r"RULE:[1:$1@$0](^upper@{realm}$)s/.*/USER-1/"])

    client.sssd.domain["case_sensitive"] = case_sensitive
    client.sssd.pam["pam_gssapi_check_upn_method"] = "krb5_localname"
    client.sssd.start()

    assert sudo_with_principal(client, kdc, "user-1", "upper") is allowed
    assert not sudo_with_principal(client, kdc, "user-1", "user-2")
