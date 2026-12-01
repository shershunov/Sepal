# Contributing

## Report a vulnerability

Report a vulnerability in private, with the procedure in [SECURITY.md](SECURITY.md).

## Report a fault

Open an issue. Give the version of Sepal, the version of Windows, and the steps that show the fault. Do not attach a vault file, an export, or a screenshot with real data. Make a new vault with test data.

## Build and check

The [README](README.md#build) gives the build tools and the build command. The checks need Git for Windows in the folder `C:\Program Files\Git` and the program [just](https://github.com/casey/just). They also need `cargo-deny`, `cargo-audit`, `cargo-machete`, `typos`, and Python 3. The recipe `just release` needs `cargo-about`, and the script `scripts/slint_icons.mjs` needs Node.js and the package `lucide-react`.

```sh
just check
```

`just check` runs the format check, clippy, the tests, and the documentation build. Then it runs the supply chain checks, the spelling check, and the text check.

## Send a change

1. Make a branch from `main`.
2. Make the change and add a test for it. A fix needs a test that fails on the old code.
3. Run `just check`. The change must pass it.
4. Open a pull request. In the description, write what the change does and why.

The first line of a commit message has the format `type(scope): summary` and at most 50 characters. The summary starts with an imperative verb. The types are `feat`, `fix`, `refactor`, `perf`, `test`, `build`, `docs`, `chore`, and `style`.

## Make a release

1. Run `just check` on the commit of the release.
2. Run `just release`. The recipe writes `sepal.exe`, `LICENSE.txt`, `THIRD-PARTY-NOTICES.txt`, and `SHA256SUMS.txt` to the folder `target/dist`.
3. Make a Git tag for the commit.
4. Upload the four files of `target/dist` to the release.

The recipe builds `sepal.exe` without the local paths of the build computer. Then it checks the binary for these paths and for the terms in the local file `.private-terms`. That file lists names that must stay out of a release. A plain `cargo build` puts these paths into the binary, so upload only the `sepal.exe` from `target/dist`.

## Rules for the code

- Keep `unsafe` code in the module `app/src/os`. Each `unsafe` block has a `SAFETY` comment.
- Write a comment where the code needs one: a reason, an invariant, a limit, a unit, or a contract.
- A change of the file format updates [docs/format.md](docs/format.md) and the damage tests.
- Keep a secret in a type that clears its memory on drop, for example `Zeroizing`.
- A new dependency needs a reason. Use a version that is two weeks old or more, and make sure that `cargo deny` accepts it.

## Rules for the text

The comments and the documents use ASD-STE100 (Simplified Technical English). Write one idea in a sentence, in simple present tense and in active voice. The texts of the user interface are shorter and use contractions.

`just step ste` checks the documents and the comments with the external checker `ste-lint.py`. Set the variable `STE_LINT` to the path of the checker, in the environment or in a file `.env` in the repository folder. If the variable is empty or the path is wrong, the step passes with a notice.

## License of a contribution

A contribution to the folder `core` has the license of that folder: MIT or Apache 2.0. A contribution to any other part of the repository has the license GPL-3.0-or-later.
