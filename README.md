# Greenlight

Give an agent your Phoenix account without giving it the power to wreck it.

Greenlight is a Solana program that holds the trading rights to a trader's [Phoenix](https://phoenix.trade) perps account. An AI agent can then trade on that account, but only inside a policy the owner sets: which markets, how large, until when, and how low the account may go. Every order is followed by a margin check on chain, and an order that breaks a rule is reverted. The agent can never withdraw, and the owner can end any agent's rights at any time.

This repo holds the program's source: everything needed to build the program that runs on Solana mainnet, byte for byte, and so to check that it is this code.

## On mainnet

| | |
| --- | --- |
| Program | [`GrEeNoD9qZvce32WPwEUGT5M8YSrn7pG5gKRcNCdMcJW`](https://explorer.solana.com/address/GrEeNoD9qZvce32WPwEUGT5M8YSrn7pG5gKRcNCdMcJW) |
| Website | [greenlight.bot](https://www.greenlight.bot) |
| Agent skill | [greenlight-solana/skill](https://github.com/greenlight-solana/skill) |

## Check the program on mainnet against this code

You need [Docker](https://docs.docker.com/get-docker/) running, and `solana-verify`:

```bash
cargo install solana-verify --version 0.6.1 --locked
```

Build, from the root of this repo:

```bash
solana-verify build --library-name greenlight "$PWD"
```

It builds inside the Docker image for Solana 3.1.10, which `Cargo.toml` names, and ends with the hash of `target/deploy/greenlight.so`. Then hash what is on mainnet:

```bash
solana-verify get-program-hash -u https://api.mainnet-beta.solana.com GrEeNoD9qZvce32WPwEUGT5M8YSrn7pG5gKRcNCdMcJW
```

The two are the same when the program on mainnet is this code.

- **Give the folder as a full path,** as `"$PWD"` does. `solana-verify` 0.6.1 misreads `.`, and stops with "the manifest-path must be a path to a Cargo.toml file".
- **Build in Docker.** A plain `cargo build-sbf` makes a program that works, but on a Mac, at least, not the same bytes: the Mac's compiler was built in another place, and that place is written into the program.

## What is here

| | |
| --- | --- |
| `src/` | The program, in Rust on [Pinocchio](https://github.com/anza-xyz/pinocchio) |
| `Cargo.toml`, `Cargo.lock` | Its dependencies, locked to the versions the program on mainnet was built with |
| `SECURITY.md` | How to report a bug |

## Licence

Business Source License 1.1: see [`LICENSE`](LICENSE). You may read, build, change and check this code as you like. Running a copy or modification of it in production needs the licensor's permission. Each version becomes available under the GNU Affero General Public License v3.0 four years after it is first published.

## Disclaimer

This program is provided "as is", without warranty of any kind, and you use it, directly or through the website or the agent skill, at your own risk. To the extent permitted by law, the licensors are not liable for any loss or damage arising from its use: from trades an agent places, from a bug in this program, in Phoenix or in Solana, or from limits that did not act as you expected. A policy's limits block orders. They do not close positions or cap losses. Nothing here is financial advice.
