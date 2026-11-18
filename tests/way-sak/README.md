# Secure attention guest walk

`sh tests/way-sak/run.sh` drives the real Ctrl+Alt+F10 chord through QMP and
checks the attention kiosk's visible phrase, isolation, closing notice, and
return to the desktop. Its live `kiosk_isolation.py` check requires no X
process or listener and records the effective runtime directory. The walk
also replaces the interposer temporarily with a readable, loadable library
that lacks `wlr_xwayland_create`; both fixed units must refuse to start.

The attention kiosk's **pre-fix X-listener failure** is established by
`tests/way-redteam5`'s `attention-xwayland-sockets` case. Earlier pre-fix
attempts of this suite stopped at the paint wait before isolation; the guest
journal shows the attention unit starting and stopping, and the saved QMP
frame still shows the desktop. Those records do not establish why the trusted
screen did not paint. This suite makes no
claim to a separate pre-fix attention result. Its current walk requires the
post-fix absence in the live guest. The installed-image walk runs the same
probe for both kiosks, including the loaded interposer and namespace checks.
