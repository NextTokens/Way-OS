# WayOS preview versions

Open **Settings → System → About** to see the installed OS version. For a bug
report, include the build ID too. Both are available in the terminal with
`grep -E '^(PRETTY_NAME|BUILD_ID)=' /etc/os-release`. The running kernel has its
own version, available with `uname -r`.

## 0.2.2 Preview

- Use the updated integrated WayOS lettering on login and first-boot setup.
  The olive symbol forms the first letter of the name.

## 0.2.1 Preview

- Install the new WayOS signature artwork, including symbol, wordmark and
  combined logo, with lettering suited to light and dark backgrounds.
- Use the combined logo at login, the wordmark during first-boot setup, and the
  compact symbol beside Ask Way. Desktop icons preserve the symbol's proportions.

## 0.2.0 Preview

- First-boot setup, the trusted attention and consent screens, and the desktop
  identify the OS as **WayOS**. New installations use `wayos` as the default
  hostname. The wordmark keeps the original symbol and updates the lettering.
- The terminal assistant can ask the configured provider to propose commands for
  a task in plain English. You can review the commands together or individually
  and choose what local output to share. This work reached test VMs during
  the previous preview cycle.
- The guest and its two identity and artwork packages now take their version
  from a single setting.

## 0.1 Preview

Early test disks shared this display version across multiple rounds of development,
including trusted consent, audit verification and experiments with the terminal
assistant. Use the original build records and disk hashes to identify those images.

## Numbering the next preview

While WayOS is in preview, a new feature milestone advances the **minor** number
and a fix to a shared preview advances the **patch** number. Development commits
between shared images use their Git revisions. Before handing out a changed
preview, update `VERSION_ID` in [brand.conf](brand/brand.conf) and add the changes
above the previous entry.

Record the version, source revision and SHA-256 of the fresh disk at handoff.
The source revision identifies the build inputs. The checksum identifies the
exact disk before its first writable boot.
