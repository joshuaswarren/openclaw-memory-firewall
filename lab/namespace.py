"""Choose a private network namespace without weakening host security."""
import sys

# A normal user on a kernel that allows unprivileged user namespaces.
UNSHARE = ['unshare', '--user', '--map-root-user', '--net']
# Already root inside a container: a network namespace is enough.
UNSHARE_NET = ['unshare', '--net']
# Distro /usr/bin/bwrap needs CAP_NET_ADMIN (for private loopback setup) and
# CAP_SETPCAP (for setpriv bounding-set drop) inside the new user namespace.
BWRAP = ['bwrap', '--unshare-user', '--unshare-net', '--uid', '0', '--gid', '0',
         '--cap-add', 'CAP_NET_ADMIN', '--cap-add', 'CAP_SETPCAP',
         '--bind', '/', '/', '--dev', '/dev', '--proc', '/proc', '--die-with-parent', '--']
PROBE_CMD = ['sh', '-c', 'ip link set lo up && setpriv --bounding-set=-all --no-new-privs true']


class NamespaceError(Exception):
    pass


def host_root_message():
    return ('Refusing to run as root on the host. Use a normal user. '
            'A container already running as root may use a network namespace only.')


def restricted_message(have_bwrap=False):
    if have_bwrap:
        return ('Ubuntu 24.04 (including DGX Spark) sets '
                'kernel.apparmor_restrict_unprivileged_userns=1 and confines /usr/bin/bwrap '
                'without CAP_NET_ADMIN. This demo will not weaken host sysctls. '
                'Run `./demo.sh --docker --check` (or `./demo.sh --docker` for the console) '
                'using the installed Docker runtime, or run inside a Linux VM whose kernel '
                'allows unprivileged user and network namespaces.')
    return ('Ubuntu 24.04 (including DGX Spark) sets '
            'kernel.apparmor_restrict_unprivileged_userns=1. This demo will not change that. '
            'Run `./demo.sh --docker --check` with Docker, or use a Linux VM whose kernel '
            'allows unprivileged user and network namespaces. Do not disable the sysctl on a shared host.')


def generic_message():
    return ('This kernel denied an unprivileged user or network namespace. '
            'Use `./demo.sh --docker --check` or a compatible Linux VM; '
            'do not weaken host security settings.')


def select_namespace(probe, euid, in_container, apparmor, have_bwrap):
    """probe(argv) returns a process exit code. 0 means the prefix supports lo + setpriv."""
    if euid == 0:
        if not in_container:
            raise NamespaceError(host_root_message())
        if probe(UNSHARE_NET + PROBE_CMD) == 0:
            return UNSHARE_NET
        raise NamespaceError('container root could not create a network namespace')
    if probe(UNSHARE + PROBE_CMD) == 0:
        return list(UNSHARE)
    if have_bwrap and probe(BWRAP + PROBE_CMD) == 0:
        return list(BWRAP)
    if apparmor == 1:
        raise NamespaceError(restricted_message(have_bwrap=have_bwrap))
    raise NamespaceError(generic_message())


def explain(error):
    print(error, file=sys.stderr)
    return 2
