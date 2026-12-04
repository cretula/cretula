TEST ONLY

These files are the fixture for examples/offline_pack_demo.rs.
They are not a release, not production data, and not a production key.

test-only-pack.vpk is a formal pack.
test-only-trust.vtb is the trust bundle handed out apart from that pack.
test-only-profile.ce is the release profile.
test-only-manifest.txt is the required list.
test-only-pins.txt is the genesis id and the lowest anchor.

Built the same way as the accepted case in tests/verify_cli_pack.rs.
Every key comes from a fixed test seed in that suite. No secret is stored here.
Do not put real data in this pack.
