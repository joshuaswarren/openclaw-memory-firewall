"""Choose a private network namespace without weakening host security."""
import sys

# A normal user on a kernel that allows unprivileged user namespaces.
UNSHARE = ['unshare', '--user', '--map-root-user', '--net']
# Already root inside a container: a network namespace is enough.
UNSHARE_NET = ['unshare', '--net']
# Ubuntu profiles /usr/bin/bwrap for user namespaces. A copy we shipped would
# still be unconfined and denied on DGX Spark, so only the distro binary works.
BWRAP = ['bwrap', '--unshare-user', '--unshare-net', '--uid', '0', '--gid', '0',
         '--bind', '/', '/', '--dev', '/dev', '--proc', '/proc', '--die-with-parent', '--']


class NamespaceError(Exception):
    pass


def host_root_message():
    return ('Refusing to run as root on the host. Use a normal user. '
            'A container already running as root may use a network namespace only.')


def restricted_message():
    return ('Ubuntu 24.04, including DGX Spark, sets '
            'kernel.apparmor_restrict_unprivileged_userns=1. This demo will not change that. '
            'Install the distro bubblewrap package so /usr/bin/bwrap can enter a user '
            'namespace, then rerun ./demo.sh. A VM whose kernel allows unprivileged user '
            'and network namespaces also works. Do not disable the sysctl on a shared host.')


def generic_message():
    return ('This kernel denied an unprivileged user or network namespace. '
            'Use a compatible Linux VM; do not weaken host security settings.')


def select_namespace(probe, euid, in_container, apparmor, have_bwrap):
    """probe(argv) returns a process exit code. True means the prefix works."""
    if euid == 0:
        if not in_container:
            raise NamespaceError(host_root_message())
        if probe(UNSHARE_NET + ['true']) == 0:
            return UNSHARE_NET
        raise NamespaceError('container root could not create a network namespace')
    if probe(UNSHARE + ['true']) == 0:
        return list(UNSHARE)
    if have_bwrap and probe(BWRAP + ['true']) == 0:
        return list(BWRAP)
    if apparmor == 1:
        raise NamespaceError(restricted_message())
    raise NamespaceError(generic_message())


def explain(error):
    print(error, file=sys.stderr)
    return 2
