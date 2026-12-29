# Website suffix snapshots

Relocker checks domain-wide login rules against a pinned [Public Suffix List](https://publicsuffix.org/list/) snapshot, including its PRIVATE section. The browser and Apple copies must use identical data. Refresh before each release and whenever a shared hosting provider changes its registration policy.

The upstream list is licensed under the [Mozilla Public License 2.0](LICENSE-MPL-2.0.txt). Its two source copies and the generated TypeScript rule table retain that license; the rest of Relocker is MIT licensed. Keep the upstream notice and this license file when redistributing the source.

From the repository root:

```sh
curl -fsSL https://publicsuffix.org/list/public_suffix_list.dat -o packages/crypto/data/public_suffix_list.dat
cp packages/crypto/data/public_suffix_list.dat apps/apple/RelockerKit/Sources/RelockerCore/Resources/public_suffix_list.dat
```

Review `known_shared_suffixes.txt` against the new list. It covers shared hosts omitted by the list. If it changes, copy it to `apps/apple/RelockerKit/Sources/RelockerCore/Resources/known_shared_suffixes.txt` too. Then run:

```sh
npm run psl:generate --workspace @relocker/crypto
npm run psl:check --workspace @relocker/crypto
npm run test --workspace @relocker/crypto
npm run test --workspace @relocker/extension
```

The generator checks both Apple resource copies before writing the TypeScript table. The crypto tests check byte parity and generated-rule parity. Review any host-policy test change before publishing a build: suffix registration policy determines where password fill is allowed.
