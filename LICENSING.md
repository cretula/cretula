# Licensing

This file is the maintainer's explanation of how cretula is licensed. It is not legal advice and it is not a contract. The legal text of the open-source license is [LICENSE](LICENSE), and if this file and `LICENSE` disagree, `LICENSE` wins. Whether your use complies with the AGPL is your own judgment; ask your own lawyer if it matters to you.

The newest version of this file is the one on GitHub: <https://github.com/cretula/cretula/blob/main/LICENSING.md>. The copy inside a published crate does not change. A commercial license you have signed always takes precedence over this file.

Copyright holder: h4lo-void.

## Two ways to use cretula

1. **Open source.** Use it under the [GNU Affero General Public License v3.0 only](LICENSE) (AGPL-3.0-only). There is no "or any later version" and no linking exception. The `license` field on crates.io is `AGPL-3.0-only` and nothing else.
2. **Commercial.** The copyright holder also sells a commercial license. It is a separate contract, signed with the copyright holder; it is not included in this repository or in the crate, and downloading the crate does not give you one.

## When you need to buy a commercial license

- You compile cretula into a closed-source application or device and give it to customers or to anyone else outside your organization.
- You put cretula into a closed-source backend of a service that people outside your organization use over a network.

In both cases the AGPL asks you to offer the complete source of your whole program under the AGPL. If you will not do that, you need a different license. The maintainer's position is that a program with cretula compiled into the same binary is a work based on cretula (a "modified version" in the words of the AGPL). The AGPL's conditions then reach the whole program, and section 13 applies when people outside your organization use it over a network. This is how we read the license we chose; it is not a court ruling, and not advice about your obligations.

## When you do not need to buy one

- **Evaluation and internal use.** The AGPL already allows you to run and modify cretula for your own use, as long as you do not pass copies on and people outside your organization do not use your version over a network (sections 2 and 13 of `LICENSE`). No separate evaluation license is involved. If your company's rules forbid even evaluating AGPL software, write to us; we can give you written permission to evaluate it.
- **Inside one organization only.** If no copy leaves your organization, and nobody outside it uses the program over a network, you do not have to publish the source and you do not have to buy anything. Servers you rent from a hosting or cloud provider count as inside. Contractors, affiliated companies and customers are outside the organization; once a copy goes to any of them you are no longer in this case, so check the table below or write to us.
- **Everything under the AGPL.** If you distribute a program containing cretula, or offer it to users over a network, and you make the complete source of that whole program available under the AGPL, you do not have to buy anything.

## Scenarios

| Situation | Buy a commercial license? |
| --- | --- |
| Evaluating or using cretula inside your organization; no copy leaves it and no outsider uses it over a network | No |
| Your whole program is published under the AGPL-3.0 | No |
| Running the unmodified `cretula-verify` as a separate tool (passing the binary on carries the usual AGPL conditions) | No |
| Compiled into a closed-source app or device that you give to customers or anyone else outside your organization | Yes |
| Part of a closed-source backend of a service for people outside your organization | Yes |
| Giving a copy to a contractor or an affiliated company | It depends on the arrangement. Please write to us |
| Wrapping cretula in a separate process and offering that to outsiders | Please write to us |

If your case is not in the table, or you are not sure, write to us. Please do not treat an unlisted case as free.

## What a commercial license covers

This section describes what we put into commercial license contracts. The signed contract is what binds both sides.

- A commercial license bought before 1.0 does not cost an upgrade fee when 1.0 is released, and it covers 1.x releases for as long as the license runs. How long it runs and what it covers are set by the contract.
- Copies of your product that you shipped while your license was in force stay licensed after the license term ends. Producing new copies after that needs a renewal. This does not apply to a license that was ended for non-payment or breach.
- It does not change the warning in the Status section of the README (byte formats and the public API may change before 1.0). It includes no support and no format guarantee unless the contract says so.

## Names and logos

The licenses described here cover the software and the files that come with it. They grant no rights in any name or logo.

## How to ask

Email <licensing@gleesying.com>. Tell us what you build, whether you ship a binary or run a service, and roughly how many people or devices are involved. Security problems do not go to this address; see [SECURITY.md](SECURITY.md).
