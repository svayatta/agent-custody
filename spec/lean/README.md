# A Lean 4 model of the verifier's Merkle checks

This is a model of the Merkle checks of the verifier in [Lean 4](https://lean-lang.org), with machine-checked proofs about that model. It is not shipped, and it is not a proof about the TypeScript or the Python code. The TypeScript and Python verifiers stay the ones people run. The model states the acceptance rule precisely. It also checks the conformance vectors as a third implementation, beside those two verifiers, and a differential fuzzer checks that it gives the same verdict as each of them on tens of thousands of generated proofs.

Tracking issue: #224.

## What is proved

The model covers the Merkle checks of the log: `verifyInclusion` and `verifyConsistency` of `log.ts`, and the hashes that they use. It does not cover signatures, canonical JSON, or the receipt checks of `verifyBundle`. No theorem here is about them.

No theorem assumes that SHA-256 has no collision. SHA-256 maps 65-byte node inputs to 32 bytes, so collisions exist, and a theorem that assumes none says nothing. Each soundness theorem has this form instead: when the check accepts, the honest conclusion holds, or a program computes a collision. The program is a **collision extractor**. It is a Lean function that reads the leaves of the tree and the inputs of the check.

In the tables, a **collision of `node`** is two different pairs of children with the same node hash (`IsCollision`).

[`AgentCustodySpec/MerkleProofs.lean`](AgentCustodySpec/MerkleProofs.lean) covers the inclusion proofs of RFC 9162, for any hash type and any `node` function. The model in [`Merkle.lean`](AgentCustodySpec/Merkle.lean) follows `packages/receipts/src/log.ts` step for step.

| Theorem | Statement |
| --- | --- |
| `verifyInclusion_complete` | For every leaf of every tree, its audit path verifies against the tree's root. |
| `inclusionRoot_eq_down` | The RFC's verification loop, which steers by the bits of the leaf index and of the last index, computes the same root as reading the audit path from the root down along the tree's own splits. This holds for every list of hashes, including ones that are too short, too long, or wrong. |
| `verifyInclusion_sound_or_collision` | If a proof verifies against the root of tree `l`, for leaf `x` at index `i` and tree size `l.length`, then one of two things holds. Either `x` is the leaf at index `i` of `l` and the proof is exactly that leaf's audit path, or the extractor `inclusionCollision l i x proof` answers a collision of `node`. |
| `inclusionCollision_isCollision` | Each answer of `inclusionCollision` is a collision of `node`. This has no hypothesis. |
| `verifyInclusion_sound` | Corollary: if `node` is injective, an accepted proof puts `x` at index `i`, and it is the audit path. An abstract hash type can have an injective `node`. SHA-256 cannot. |
| `verifyInclusion_member` | For any index and any tree size, also a size that is not `l.length`: if a proof for `x` verifies against the root of tree `l`, then the extractor `inclusionMember l i n x proof` has an answer, and the answer holds. An answer is one of six cases: `x` is a leaf of `l`; `l` is empty and `x` is the empty tree's root; `x` is the node hash of two values that the answer gives; the node hash of two values that the answer gives is the empty tree's root; that node hash is a leaf of `l`; or the answer is a collision of `node`. |
| `inclusionMember_holds` | Each answer of `inclusionMember` holds. This has no hypothesis. |

[`AgentCustodySpec/ConsistencyProofs.lean`](AgentCustodySpec/ConsistencyProofs.lean) covers the consistency proofs, modelled from `verifyConsistency` and `subproof` in `log.ts`.

| Theorem | Statement |
| --- | --- |
| `iterC_eq_downC` | For `0 < m < n` and every list of hashes, the RFC's consistency loop computes the same old and new roots as reading the proof from the root down along the tree's splits. |
| `verifyConsistency_sound_or_collision` | If the check accepts an old root against the root of tree `l`, for an old size `m ≤ l.length`, then one of two things holds. Either the old root is the root of the first `m` leaves of `l`, or the extractor `consistencyCollision l m oldRoot proof` answers a collision of `node`. |
| `consistencyCollision_isCollision` | Each answer of `consistencyCollision` is a collision of `node`. This has no hypothesis. |
| `verifyConsistency_sound` | Corollary: if `node` is injective, an accepted old root is the root of the first `m` leaves. |

Writing this proof found a gap. `log.ts` accepted any old root at old size 0, while the Python verifier required the empty tree's root. With that case the theorem is false. Since #226, all three verifiers require `sha256("")` at size 0, for the new head too when both sizes are 0, and vectors cover both cases. This model follows the rules of #226, so it lands after #226.

[`AgentCustodySpec/Sha256.lean`](AgentCustodySpec/Sha256.lean) has one theorem about the model's SHA-256.

| Theorem | Statement |
| --- | --- |
| `Sha256.hash_size` | `(Sha256.hash m).size = 32` for every input `m`. The proof unfolds `hash`: the state is 8 words before and after each block, and the output loop pushes 4 bytes for each word. It says nothing more about the digest. |

[`AgentCustodySpec/LogProofs.lean`](AgentCustodySpec/LogProofs.lean) applies the generic theorems to the log's own hash. [`Log.lean`](AgentCustodySpec/Log.lean) runs on 32-byte digests, behind the same hex checks that `log.ts` runs before its loops. `leafInput data` is `0x00 ‖ data`, and `nodeInput left right` is `0x01 ‖ left ‖ right`. A **SHA-256 collision** is two different byte strings with the same `Sha256.hash` (`Sha256Collision`).

| Theorem | Statement |
| --- | --- |
| `Log.verifyInclusion_parsed` | The hex layer only refuses: an accepted check is the generic check on the parsed digests. |
| `Log.verifyInclusion_complete` | On parsed digests, every audit path verifies against the tree's root. |
| `Log.nodeInput_inj` | On 32-byte children, two node inputs that are the same byte string have the same children. |
| `Log.collisionInputs_collision` | A collision of `nodeHash` is a SHA-256 collision on two different 65-byte inputs, the two node inputs. |
| `Log.verifyInclusion_sound_or_collision` | If `Log.verifyInclusion` accepts a check against the root of tree `leaves`, at tree size `leaves.length`, then one of two things holds. Either the 32-byte leaf is at its index and the proof is the audit path, or the extractor `Log.inclusionCollision leaves i leaf proof` answers two different 65-byte inputs with the same SHA-256 digest. |
| `Log.inclusionCollision_sound` | Each answer of `Log.inclusionCollision` is two different 65-byte inputs with the same SHA-256 digest. This has no hypothesis. |
| `Log.verifyConsistency_sound_or_collision` | If `Log.verifyConsistency` accepts an old root against the root of tree `leaves`, for an old size `m ≤ leaves.length`, then one of two things holds. Either the old root is the root of the first `m` leaves, or the extractor `Log.consistencyCollision leaves m oldRoot proof` answers two different 65-byte inputs with the same SHA-256 digest. |
| `Log.consistencyCollision_sound` | Each answer of `Log.consistencyCollision` is two different 65-byte inputs with the same SHA-256 digest. This has no hypothesis. |
| `Log.leafInput_ne_nodeInput` | Domain separation: a leaf input and a node input are different byte strings, because the first byte is `0x00` in one and `0x01` in the other. |
| `Log.leafHash_eq_nodeHash_collision` | If a leaf hash is equal to a node hash, the leaf input and the node input are a SHA-256 collision. |
| `Log.leafHash_inj_or_collision` | Two entries with the same leaf hash are the same entry, or their leaf inputs are a SHA-256 collision. |
| `Log.verifyInclusion_entry` | The tree is over the leaf hashes of `entries`. If `Log.verifyInclusion` accepts the leaf hash of `data` at index `i`, at tree size `entries.length`, then one of three things holds. `data` is the entry at index `i`. Or the entry at index `i` is another entry `e`, and `leafInput e` and `leafInput data` are a SHA-256 collision. Or the extractor `Log.inclusionCollision` answers two different 65-byte inputs with the same SHA-256 digest. |
| `Log.verifyInclusion_entry_any_size` | The same tree, any index and any tree size. If `Log.verifyInclusion` accepts the leaf hash of `data`, then `data` is one of the entries, or the extractor `Log.entryCollision entries i n data proof` answers two different byte strings with the same SHA-256 digest. The theorem does not say at which index `data` is. |
| `Log.entryCollision_sound` | Each answer of `Log.entryCollision` is two different byte strings with the same SHA-256 digest. This has no hypothesis. |

`Log.entryCollision` runs `inclusionMember` and turns its answer into two byte strings. When the walk of a proof ends at an interior node of the tree, and the hash of that node is the leaf hash of `data`, the two byte strings are `leafInput data` and the node input of that node. They are different because of the first byte. The other answers are a leaf input and the empty input, a node input and the empty input, a node input and the leaf input of an entry, the leaf inputs of two entries, or two node inputs. So `Log.verifyInclusion_entry_any_size` does not say that such a proof is refused. It says that, when the check accepts it and `data` is not an entry, the program computes a SHA-256 collision from the entries and the inputs of the check.

In each theorem above, the alternative to the honest conclusion names its values: it is the answer of an extractor, or it is about the entry at index `i`. No theorem has an alternative of the form "a collision exists", because that statement is true by itself and such a theorem would hold for any check.

Each theorem depends only on Lean's standard axioms: `propext`, `Classical.choice` and `Quot.sound`. [`check-axioms.sh`](check-axioms.sh) prints the axioms of every theorem above with `#print axioms` ([`Axioms.lean`](Axioms.lean)). It fails if any theorem depends on another axiom, which is how a `sorry` (`sorryAx`), a `native_decide` (`Lean.ofReduceBool`), or a new `axiom` would show.

## What is assumed

- **Nothing about SHA-256 is assumed in a theorem.** The theorems above give a collision. They do not say that a collision is hard to find. That SHA-256 collisions are hard to find is the usual trust in SHA-256, and it stays outside the model.
- **`Sha256.hash` is the model's SHA-256, and it is tested, not proved.** No theorem says that `Sha256.hash` computes the function of FIPS 180-4. `lake exe vectors` checks the FIPS examples and the Merkle vectors, and the fuzzer compares the model's verdicts with those of the three verifiers. Only the width of the digest is proved.
- **An extractor reads the leaves of the tree.** `inclusionCollision`, `consistencyCollision` and `inclusionMember` take the leaf hashes of the tree whose root the check used, and `Log.entryCollision` takes the entries. A party that has an accepted proof and not the leaves cannot run them.
- **The width of each hash.** On byte arrays of any width, `sha256(0x01 ‖ left ‖ right)` keeps its input when the boundary between the children moves, and that is not a collision. So the model, like `log.ts` and the Python verifier, refuses before the loop any proof hash that is not 64 lowercase hex digits, any root that is not 64 lowercase hex digits, and any leaf that is not 32 bytes. The theorems of `LogProofs.lean` are about checks that pass those refusals.
- **Not modelled: signatures, canonical JSON, and the receipt checks.** The model has no Ed25519, no DSSE envelope, no signed tree head, no canonical JSON, and none of the checks of `verifyBundle` (delegation, approvals, capture notes, facts). The theorems take the root of the tree as given. That the root comes from a signed tree head is a check of `verifyBundle`, outside the model.
- **Sizes and indices are integers.** The model takes natural numbers. `log.ts` works on JavaScript numbers, so before its loops it refuses any index or size that is not a non-negative safe integer (`Number.isSafeInteger`). Without that check, the loops halve with floor and a fraction walks a real path: leaf 2's proof also passed at index 2.5. Vectors cover it, and `lake exe vectors` requires a case whose size is not a natural number to expect a refusal.
- **Sizes below 2^53.** `log.ts` works on JavaScript numbers, which are exact up to 2^53, and refuses any size above 2^53 − 1. The model and the Python verifier take any natural number, so the three agree on sizes up to 2^53 − 1 only. Until the fuzzer below was added, the power-of-two test of `verifyConsistency` was `(oldSize & (oldSize - 1)) === 0` in both TypeScript verifiers. JavaScript's `&` works on the low 32 bits of each side, so an old size such as 2^32 + 1 counted as a power of two, and an honest proof from it was refused. The model copied that test. The fuzzer's cases past 2^32 found that Python disagreed. Now all three test the whole size: `isPowerOfTwo` in TypeScript, `&&&` on natural numbers here, `&` on Python integers. This was a completeness gap, not a soundness one: the soundness theorem held whichever way the test went.
- **`subproof` within its domain.** `log.ts` calls `subproof` only with `0 < m < n`. Outside that range it would reach a range of one leaf and recurse forever. The model answers `[]` there instead.
- **The tree size comes from the signed head.** An inclusion check does not pin the tree size by itself. For a leaf in the left subtree, the same proof verifies at size 6 against a 7-leaf root, and a 6-leaf list with that root exists. `verifyBundle` compares the proof's `treeSize` with the signed tree head. The soundness theorems take the tree size as the number of leaves. At another size, only `verifyInclusion_member` and `Log.verifyInclusion_entry_any_size` apply.

## Run it

Install [elan](https://github.com/leanprover/elan), then run this from this directory:

```bash
lake build
```

```bash
lake exe vectors
```

`lake build` checks every proof. `lake exe vectors` runs these checks:
- the FIPS 180-4 SHA-256 examples;
- the generic extractors on a weak hash, `(a + b) % 4`: a proof for another leaf, another old root, and an interior node as a leaf at another tree size are accepted, and each extractor answers the expected values;
- `packages/receipts/vectors/merkle.json`: the leaf hashes, the root of every prefix, each inclusion and consistency verdict, and that `path` and `consistencyProof` produce each vector's proof;
- changes that each accepted vector must refuse, because the vectors themselves hold almost only accepted proofs:
  - another leaf, index or root;
  - a proof that is too short or too long;
  - each proof hash replaced in turn;
  - uppercase proof hashes, and an uppercase root;
  - a 31-byte leaf;
  - for consistency, another old root or old size.

```bash
./check-axioms.sh
```

## Differential fuzzing

The vectors hold 7 leaves. The fuzzer ties the model to the shipped verifiers on many more cases. Run this from this directory, with `bun` and `uv` installed:

```bash
bun fuzz/merkle.ts --seed random
```

[`fuzz/merkle.ts`](fuzz/merkle.ts) makes 200 trees of random leaves (`--trees`), of 0 to 300 leaves, with the sizes around powers of two first. For each tree it takes honest inclusion and consistency proofs from `log.ts` and changes each one in turn:
- another leaf, a 31-byte or 33-byte leaf, another index or tree size, another root;
- for consistency, another old or new root, old or new size, or the two heads swapped;
- a proof that is too short or too long, has its first hash dropped, has the old root put in front, or has one hash replaced;
- uppercase proof hashes, and an uppercase root.

It adds the same cases for a tree whose leaves are all the same. There a subtree's hash depends only on its size, so the roots and proofs of trees of 2^32 − 1, 2^32, 2^32 + 1, 2^32 + 2 and 2^53 − 1 leaves cost a few hundred hashes. No case has a size above 2^53 − 1, the limit of `log.ts`.

Each case goes to four verifiers:
- the model, through `lake exe oracle` ([`Oracle.lean`](Oracle.lean)), which reads the cases as JSON lines and prints `accept` or `refuse` for each;
- `verifyInclusion` and `verifyConsistency` of `packages/receipts/src/log.ts`;
- the same functions of `packages/state/src/verify-web.ts`, the WebCrypto verifier of the browser page and the offline case files;
- the Python verifier `agent_custody.verify`, through [`fuzz/merkle.py`](fuzz/merkle.py). It runs the same hex checks as a bundle check (`_hashes`, `HEX64`), then `root_from_inclusion` or `verify_consistency`.

The run fails when two verifiers disagree on a case, or when any verifier refuses an honest proof. It prints the first 20 failing cases and the seed. `--seed <n>` replays a run.

The `lean` workflow runs the build, the axioms check, the vectors, and the fuzzer twice: once with the fixed seed 20261108, and once with a random seed. It fails on any `sorry`.

## Still to do

The fuzzer checks the hand-written code against the model on the cases it generates. It does not prove that they are the same program.

The remaining items of #224:
- completeness of the consistency check (each proof that `consistencyProof` makes verifies);
- a proof that `Sha256.hash` is the function of FIPS 180-4;
- the receipt acceptance rule of `verifyBundle`, with its signatures;
- canonical JSON.
