# SPDX-License-Identifier: GPL-3.0-or-later
# Sourced by image/secureboot/build-kernel.sh: the signer of a built module, read with modinfo.
# modinfo (kmod) is a program of /usr/sbin on Debian, which an ordinary user's PATH does not hold:
# it is taken from PATH and then from /usr/sbin and /sbin, as tools/instance/mk-modules.sh takes
# depmod. A machine without it, or a modinfo that cannot read a module, fails loudly (status 2):
# neither may read as a module that the project key did not sign.
#   module_signer_ready              before the build: status 2 when there is no modinfo
#   module_signed <module> <signer>  status 1 when <signer> did not sign <module>, 2 when modinfo
#                                    cannot read it
module_signer_ready() {
    PATH="$PATH:/usr/sbin:/sbin"
    command -v modinfo > /dev/null 2>&1 || {
        echo "way-secureboot: no modinfo on this machine (kmod; looked in PATH, /usr/sbin and /sbin): the modules' signers cannot be read" >&2
        exit 2
    }
}

module_signed() {
    _ms_signer=$(prlimit --core=1:1 -- modinfo -F signer "$1") || {
        echo "way-secureboot: modinfo could not read ${1#"${WL_KERNEL_OUT:-}/"} (status $?): its signer is not known" >&2
        exit 2
    }
    [ "$_ms_signer" = "$2" ] || {
        echo "way-secureboot: ${1#"${WL_KERNEL_OUT:-}/"} is not signed by the project key (its signer: ${_ms_signer:-none})" >&2
        exit 1
    }
}
