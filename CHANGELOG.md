# Changelog

## 0.1.0 (2026-12-28)


### Features

* add exploit orchestration engine ([c6fdb8a](https://github.com/Gl0ttis/ps5-blu-point-rs/commit/c6fdb8af0499508157c56d809f912051fa54612e))
* add external binaries and elfldr submodule ([03b262e](https://github.com/Gl0ttis/ps5-blu-point-rs/commit/03b262e6749e98060e7ab752250f580ce44c4eea))
* add relapse orchestrator and kernel exploit stages ([70d9f1f](https://github.com/Gl0ttis/ps5-blu-point-rs/commit/70d9f1fa7ee00b0efbebac143fb15d9c66ed2620))
* embed payload binaries for single-file delivery ([b0d3750](https://github.com/Gl0ttis/ps5-blu-point-rs/commit/b0d37501e610c93500a3247a0865866a72dc0f3c))
* initial Rust port of PS5 DHCPv6 RCE framework ([6ff21e2](https://github.com/Gl0ttis/ps5-blu-point-rs/commit/6ff21e2ba2c71c00eaa50f66f70f773e544144c7))
* update to nkexp post-escalation flow ([b3ee74f](https://github.com/Gl0ttis/ps5-blu-point-rs/commit/b3ee74f12ed4c859ba742bee9c10bb0f7078fa1d))


### Bug Fixes

* add SHA256 integrity check on post_return_repair.bin ([0a8ae90](https://github.com/Gl0ttis/ps5-blu-point-rs/commit/0a8ae90166837d2821a756b4584dbf7ec59c43b2))
* correct OOB advertise IA_ADDR truncation ([c924178](https://github.com/Gl0ttis/ps5-blu-point-rs/commit/c9241784d645675c2b0ae13fcc229d4c303bfaf7))
* gate release workflow on CI success ([bf8cf86](https://github.com/Gl0ttis/ps5-blu-point-rs/commit/bf8cf86a8248fe8d01fba52732bbb1f7043a1e19))
* resolve all clippy lints and add AGENTS.md ([ade2452](https://github.com/Gl0ttis/ps5-blu-point-rs/commit/ade2452a4eb7fbbc0d0d2e297f96d008f1dc6819))
* retry initial RA until network is reachable ([f7577b8](https://github.com/Gl0ttis/ps5-blu-point-rs/commit/f7577b80250f5d9f72b93d7cf64bb42c04db44f8))
* revert release workflow to trigger on push to main ([969349f](https://github.com/Gl0ttis/ps5-blu-point-rs/commit/969349fc3846b3e93f22d917e2c09a3b01846061))
* start exploit timer at successful Solicit, not first Solicit ([70b269f](https://github.com/Gl0ttis/ps5-blu-point-rs/commit/70b269fd07d0ae449d1048ba1e23bd27c648a76a))
* use dynamic buf_data_off in GOT leak packet ([d08119b](https://github.com/Gl0ttis/ps5-blu-point-rs/commit/d08119bc8be81fc56f8972a218fbc43478b796c7))
* use socket interface index for link-local sends ([3ca9ec7](https://github.com/Gl0ttis/ps5-blu-point-rs/commit/3ca9ec791b06b3d4274f15d6895b146b63f03117))
