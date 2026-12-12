# jigworks-demo-fw

Zephyr's `samples/basic/blinky` (Apache-2.0, from the Zephyr project) with a
[Jigworks](https://github.com/jigworks-dev/jigworks) plan: build for the nRF52840 DK and the nRF5340 DK, flash it
on a bench board, check the LED toggles once a second, and keep ROM growth under 1%.

A test repository for Jigworks' forge integration (commit statuses, PR comments).

Pull requests from forks build right away; they run on the bench once a maintainer comments
`/jigworks approve <sha>` on the PR; each new commit needs a new approval.
