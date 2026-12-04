# i2phone

> **In Rust We Trust (c) Don't snitch on your own crew — nobody's clocking you.**

Made with love, like proper Nestlé chocolate: smooth, no bitter aftertaste.
Respect to yourself, your brothers and your sisters. The code is fully open,
commented and documented, and every build runs on GitHub's own independent
runners. No backroom, no cooked binaries.

No big secret here. Your browser runs a real I2P router (Emissary compiled to
WebAssembly) with a fresh, memory-only I2P identity on every start. The
softphone opens 16 application streams to your card's I2P address through that
router. Ordinary tabs connect it to Yggdrasil over WebSockets and public IPv4
NTCP2 peers over Tor simultaneously. The handset shows which paths have
authenticated I2P links. One path can carry a call while the other connects.
The installed Chrome IWA can use Direct Sockets to public I2P peers.
Regular cards offer a local preview while offline. Trial calls require a live
connection. A saved card connects on page load. The handset shows progress
until the gateway confirms registration. Idle lines send no periodic phone messages.

Got questions? Open the code and read it. Start with [docs/](docs/README.md).

License: GPL-3.0-only, see [LICENSE](LICENSE).
