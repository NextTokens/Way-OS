# SPDX-License-Identifier: GPL-3.0-or-later
# Sourced by run.sh and run-rt.sh: which kernel modules go into a battery's payload.
#
# pack_modules <kernel output> <payload> <module>...
#   Each <module> is a path inside the kernel output (drivers/way/engine/way_engine.ko). It is
#   packed only when the output's last build made it: modules.order, which every build of the
#   output writes anew, names it. A .ko file in the output that modules.order does not name is
#   left from an earlier configuration of the same folder: it was built for another kernel,
#   and the module loader refuses it (the size of struct module, its BTF), which is a
#   warning-level record that fails the run. A payload folder is reused from run to run and
#   from mode to mode, so every listed module is first removed from it: a copy made for
#   another variant is never loaded either.
#   A module the booted build does not make is reported in one line, WAY-RT-MODULE not packed, with
#   the reason; test.sh loads only what is packed.
pack_modules() {
    _pm_out=$1 _pm_payload=$2
    shift 2
    for _pm_module in "$@"; do
        _pm_name=$(basename -- "$_pm_module" && echo .)
        _pm_name=${_pm_name%?}; _pm_name=${_pm_name%?}
        rm -f "${_pm_payload:?}/${_pm_name:?}"
        if grep -qx "${_pm_module%.ko}.o" "$_pm_out/modules.order" 2>/dev/null && [ -f "$_pm_out/$_pm_module" ]; then
            cp "$_pm_out/$_pm_module" "$_pm_payload/"
        elif [ -f "$_pm_out/$_pm_module" ]; then
            echo "WAY-RT-MODULE not packed ${_pm_name%.ko}: not built by the booted kernel's configuration" \
                 "($_pm_out/modules.order does not name it; the file there is left from an earlier build and is not packed)"
        else
            echo "WAY-RT-MODULE not packed ${_pm_name%.ko}: not built by the booted kernel's configuration"
        fi
    done
}
