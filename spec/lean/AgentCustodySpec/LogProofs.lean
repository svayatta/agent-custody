/-
The theorems of `MerkleProofs.lean` and `ConsistencyProofs.lean` for the log's own hash, `Log.nodeHash`, and its hex
checks.

No theorem here assumes that SHA-256 has no collision. That assumption is false for a function from 65 bytes to 32
bytes. Each soundness theorem has this form: an accepted check gives the honest conclusion, or a program computes two
different byte strings with the same SHA-256 digest.
-/
import AgentCustodySpec.Log
import AgentCustodySpec.MerkleProofs
import AgentCustodySpec.ConsistencyProofs

namespace AgentCustodySpec.Log
open AgentCustodySpec

/-! ## SHA-256 collisions -/

/-- A SHA-256 collision: two different byte strings with the same digest. -/
def Sha256Collision (x y : ByteArray) : Prop := x ≠ y ∧ Sha256.hash x = Sha256.hash y

/-- A SHA-256 collision on two 65-byte inputs, the width of a node input. -/
def NodeInputCollision (c : ByteArray × ByteArray) : Prop :=
  c.1.size = 65 ∧ c.2.size = 65 ∧ Sha256Collision c.1 c.2

theorem hash_eq_of_sha256_eq {x y : ByteArray} (h : sha256 x = sha256 y) : Sha256.hash x = Sha256.hash y :=
  congrArg Subtype.val h

theorem nodeInput_size (l r : Digest) : (nodeInput l r).size = 65 := by
  unfold nodeInput; rw [ByteArray.size_append, ByteArray.size_append, l.2, r.2]; rfl

/-- On 32-byte children the node input keeps both children. -/
theorem nodeInput_inj {a b c d : Digest} (h : nodeInput a b = nodeInput c d) : a = c ∧ b = d := by
  have e := congrArg ByteArray.data h
  simp only [nodeInput, ByteArray.data_append] at e
  have ha : a.1.data.size = 32 := a.2
  have hc : c.1.data.size = 32 := c.2
  obtain ⟨e1, e2⟩ := Array.append_inj e (by simp [Array.size_append, ha, hc])
  obtain ⟨-, e3⟩ := Array.append_inj e1 rfl
  exact ⟨Subtype.ext (ByteArray.ext e3), Subtype.ext (ByteArray.ext e2)⟩

theorem leafInput_inj {a b : ByteArray} (h : leafInput a = leafInput b) : a = b := by
  have e := congrArg ByteArray.data h
  simp only [leafInput, ByteArray.data_append] at e
  exact ByteArray.ext (Array.append_inj e rfl).2

/-- Domain separation: a leaf input starts with 0x00 and a node input with 0x01, so the two are different. -/
theorem leafInput_ne_nodeInput (data : ByteArray) (l r : Digest) : leafInput data ≠ nodeInput l r := by
  intro h
  have e := congrArg (fun b => b.data[0]?) h
  simp only [leafInput, nodeInput, ByteArray.data_append, Array.append_assoc] at e
  rw [Array.getElem?_append_left (by decide), Array.getElem?_append_left (by decide)] at e
  exact absurd e (by decide)

theorem leafInput_ne_empty (data : ByteArray) : leafInput data ≠ ByteArray.empty := by
  intro h
  have e := congrArg ByteArray.size h
  rw [leafInput, ByteArray.size_append] at e
  have h1 : (ByteArray.mk #[0x00]).size = 1 := rfl
  have h0 : ByteArray.empty.size = 0 := rfl
  omega

theorem nodeInput_ne_empty (l r : Digest) : nodeInput l r ≠ ByteArray.empty := by
  intro h
  have e := congrArg ByteArray.size h
  rw [nodeInput_size] at e
  have h0 : ByteArray.empty.size = 0 := rfl
  omega

/-- The two 65-byte node inputs of a collision of `nodeHash`. -/
def collisionInputs (c : (Digest × Digest) × (Digest × Digest)) : ByteArray × ByteArray :=
  (nodeInput c.1.1 c.1.2, nodeInput c.2.1 c.2.2)

/-- A collision of `nodeHash` is a SHA-256 collision on two different 65-byte inputs. -/
theorem collisionInputs_collision {c : (Digest × Digest) × (Digest × Digest)} (h : Merkle.IsCollision nodeHash c) :
    NodeInputCollision (collisionInputs c) := by
  obtain ⟨hne, he⟩ := h
  refine ⟨nodeInput_size _ _, nodeInput_size _ _, ?_, hash_eq_of_sha256_eq he⟩
  intro e
  obtain ⟨h1, h2⟩ := nodeInput_inj e
  exact hne (Prod.ext h1 h2)

/-! ## The inclusion check -/

/-- What the hex layer adds: it only refuses. An accepted check is the generic check on the parsed digests. -/
theorem verifyInclusion_parsed {leaf : ByteArray} {i n : Nat} {proof : List String} {rootHex : String}
    (h : verifyInclusion leaf i n proof rootHex = true) :
    ∃ l p r, digestOf leaf = some l ∧ proof.mapM hashOfHex = some p ∧ rootOfHex rootHex = some r ∧
      Merkle.verifyInclusion nodeHash l i n p r = true := by
  unfold verifyInclusion at h
  split at h
  · exact ⟨_, _, _, by assumption, by assumption, by assumption, h⟩
  · simp at h

theorem digestOf_val {b : ByteArray} {d : Digest} (h : digestOf b = some d) : d.1 = b := by
  unfold digestOf at h
  split at h
  · cases h; rfl
  · cases h

/--
The collision extractor of the log's inclusion check. It is a program. Given the tree `leaves` and the inputs of a
check, it answers two byte strings, or `none`.
-/
def inclusionCollision (leaves : List Digest) (i : Nat) (leaf : ByteArray) (proof : List String) :
    Option (ByteArray × ByteArray) :=
  match digestOf leaf, proof.mapM hashOfHex with
  | some l, some p => (Merkle.inclusionCollision nodeHash emptyRoot leaves i l p).map collisionInputs
  | _, _ => none

/-- Each answer of `inclusionCollision` is two different 65-byte inputs with the same SHA-256 digest. -/
theorem inclusionCollision_sound {leaves : List Digest} {i : Nat} {leaf : ByteArray} {proof : List String}
    {c : ByteArray × ByteArray} (h : inclusionCollision leaves i leaf proof = some c) : NodeInputCollision c := by
  unfold inclusionCollision at h
  split at h
  · obtain ⟨c', hc', rfl⟩ := Option.map_eq_some_iff.mp h
    exact collisionInputs_collision (Merkle.inclusionCollision_isCollision nodeHash emptyRoot hc')
  · cases h

/--
Soundness of the log's inclusion check, with no assumption on SHA-256. When `log.ts` accepts a check against the root
of the tree `leaves`, one of two things holds. Either the 32-byte `leaf` is at index `i` and the proof is the audit
path of `i`, or `inclusionCollision` answers two different 65-byte inputs with the same SHA-256 digest.
-/
theorem verifyInclusion_sound_or_collision (leaves : List Digest) (i : Nat) (leaf : ByteArray)
    (proof : List String) (rootHex : String) (hr : rootOfHex rootHex = some (root leaves))
    (h : verifyInclusion leaf i leaves.length proof rootHex = true) :
    (∃ d, leaves[i]? = some d ∧ d.1 = leaf ∧ proof.mapM hashOfHex = some (path i leaves)) ∨
      ∃ c, inclusionCollision leaves i leaf proof = some c ∧ NodeInputCollision c := by
  obtain ⟨l, p, r, hl, hp, hr', hv⟩ := verifyInclusion_parsed h
  rw [hr] at hr'; cases hr'
  rcases Merkle.verifyInclusion_sound_or_collision nodeHash emptyRoot leaves i l p hv with
    ⟨h1, h2⟩ | ⟨c, hc, hcol⟩
  · exact Or.inl ⟨l, h1, digestOf_val hl, by rw [hp, h2]; rfl⟩
  · refine Or.inr ⟨collisionInputs c, ?_, collisionInputs_collision hcol⟩
    simp [inclusionCollision, hl, hp, hc]

/-- Completeness of the log's inclusion check, on parsed digests: every audit path verifies. -/
theorem verifyInclusion_complete (leaves : List Digest) (i : Nat) (x : Digest) (hx : leaves[i]? = some x) :
    Merkle.verifyInclusion nodeHash x i leaves.length (path i leaves) (root leaves) = true :=
  Merkle.verifyInclusion_complete nodeHash emptyRoot leaves i x hx

/-! ## The consistency check -/

/--
The collision extractor of the log's consistency check. It is a program. Given the tree `leaves` and the inputs of a
check, it answers two byte strings, or `none`.
-/
def consistencyCollision (leaves : List Digest) (m : Nat) (oldRootHex : String) (proof : List String) :
    Option (ByteArray × ByteArray) :=
  match rootOfHex oldRootHex, proof.mapM hashOfHex with
  | some o, some p => (Merkle.consistencyCollision nodeHash emptyRoot leaves m o p).map collisionInputs
  | _, _ => none

/-- Each answer of `consistencyCollision` is two different 65-byte inputs with the same SHA-256 digest. -/
theorem consistencyCollision_sound {leaves : List Digest} {m : Nat} {oldRootHex : String} {proof : List String}
    {c : ByteArray × ByteArray} (h : consistencyCollision leaves m oldRootHex proof = some c) :
    NodeInputCollision c := by
  unfold consistencyCollision at h
  split at h
  · obtain ⟨c', hc', rfl⟩ := Option.map_eq_some_iff.mp h
    exact collisionInputs_collision (Merkle.consistencyCollision_isCollision nodeHash emptyRoot hc')
  · cases h

/--
Soundness of the log's consistency check, with no assumption on SHA-256. When `log.ts` accepts an old root against the
root of the tree `leaves`, for an old size `m ≤ leaves.length`, one of two things holds. Either the old root is the
root of the first `m` leaves, or `consistencyCollision` answers two different 65-byte inputs with the same SHA-256
digest.
-/
theorem verifyConsistency_sound_or_collision (leaves : List Digest) (m : Nat) (oldRootHex newRootHex : String)
    (proof : List String) (hm : m ≤ leaves.length) (hr : rootOfHex newRootHex = some (root leaves))
    (h : verifyConsistency m oldRootHex leaves.length newRootHex proof = true) :
    (∃ o, rootOfHex oldRootHex = some o ∧ o = root (leaves.take m)) ∨
      ∃ c, consistencyCollision leaves m oldRootHex proof = some c ∧ NodeInputCollision c := by
  unfold verifyConsistency at h
  split at h
  · rename_i o r p ho hr' hp
    rw [hr] at hr'; cases hr'
    rcases Merkle.verifyConsistency_sound_or_collision nodeHash emptyRoot leaves m o p hm h with hs | ⟨c, hc, hcol⟩
    · exact Or.inl ⟨o, ho, hs⟩
    · refine Or.inr ⟨collisionInputs c, ?_, collisionInputs_collision hcol⟩
      simp [consistencyCollision, ho, hp, hc]
  · simp at h

/-! ## Leaf hashes and domain separation -/

/-- Two entries with the same leaf hash are the same entry, or their leaf inputs are a SHA-256 collision. -/
theorem leafHash_inj_or_collision {a b : ByteArray} (h : leafHash a = leafHash b) :
    a = b ∨ Sha256Collision (leafInput a) (leafInput b) := by
  by_cases e : a = b
  · exact Or.inl e
  · exact Or.inr ⟨fun hi => e (leafInput_inj hi), hash_eq_of_sha256_eq h⟩

/--
Domain separation. A leaf hash that is also a node hash gives a SHA-256 collision: the leaf input and the node input
are different byte strings with the same digest.
-/
theorem leafHash_eq_nodeHash_collision {data : ByteArray} {l r : Digest} (h : leafHash data = nodeHash l r) :
    Sha256Collision (leafInput data) (nodeInput l r) :=
  ⟨leafInput_ne_nodeInput data l r, hash_eq_of_sha256_eq h⟩

/--
Entries at the signed tree size. `entries` are the entries of the log, and the tree is over their leaf hashes. When
`log.ts` accepts a check of the leaf hash of `data` at index `i` against the root of that tree, one of three things
holds. `data` is the entry at index `i`. Or the entry at index `i` is another entry, and its leaf input and the leaf
input of `data` are a SHA-256 collision. Or `inclusionCollision` answers two different 65-byte inputs with the same
SHA-256 digest.
-/
theorem verifyInclusion_entry (entries : List ByteArray) (i : Nat) (data : ByteArray) (proof : List String)
    (rootHex : String) (hr : rootOfHex rootHex = some (root (entries.map leafHash)))
    (h : verifyInclusion (leafHash data).1 i entries.length proof rootHex = true) :
    entries[i]? = some data ∨
      (∃ e, entries[i]? = some e ∧ Sha256Collision (leafInput e) (leafInput data)) ∨
      ∃ c, inclusionCollision (entries.map leafHash) i (leafHash data).1 proof = some c ∧ NodeInputCollision c := by
  rw [← List.length_map (f := leafHash)] at h
  rcases verifyInclusion_sound_or_collision _ i _ proof rootHex hr h with ⟨d, h1, h2, -⟩ | hc
  · rw [List.getElem?_map, Option.map_eq_some_iff] at h1
    obtain ⟨e, he, rfl⟩ := h1
    rcases leafHash_inj_or_collision (Subtype.ext h2) with rfl | hc
    · exact Or.inl he
    · exact Or.inr (Or.inl ⟨e, he, hc⟩)
  · exact Or.inr (Or.inr hc)

/--
The collision extractor for an entry at any tree size. It is a program. It runs `Merkle.inclusionMember` on the tree
over the leaf hashes of `entries`, and it turns the answer into two byte strings:
- for `leaf`, the leaf input of an entry that is not `data` and has the leaf hash of `data`, and the leaf input of
  `data`;
- for `emptyRoot`, the leaf input of `data` and the empty byte string;
- for `leafIsNode`, the leaf input of `data` and a node input;
- for `nodeIsEmpty`, a node input and the empty byte string;
- for `nodeIsLeaf`, the leaf input of an entry with that node hash as its leaf hash, and the node input;
- for `collision`, two node inputs.
-/
def entryCollision (entries : List ByteArray) (i n : Nat) (data : ByteArray) (proof : List String) :
    Option (ByteArray × ByteArray) :=
  match proof.mapM hashOfHex with
  | none => none
  | some p =>
    match Merkle.inclusionMember nodeHash emptyRoot (entries.map leafHash) i n (leafHash data) p with
    | none => none
    | some .leaf =>
      (entries.find? (fun e => decide (leafHash e = leafHash data ∧ e ≠ data))).map
        (fun e => (leafInput e, leafInput data))
    | some .emptyRoot => some (leafInput data, ByteArray.empty)
    | some (.leafIsNode a b) => some (leafInput data, nodeInput a b)
    | some (.nodeIsEmpty a b) => some (nodeInput a b, ByteArray.empty)
    | some (.nodeIsLeaf a b) =>
      (entries.find? (fun e => decide (leafHash e = nodeHash a b))).map (fun e => (leafInput e, nodeInput a b))
    | some (.collision c) => some (collisionInputs c)

/-- Each answer of `entryCollision` is a SHA-256 collision. This needs no hypothesis. -/
theorem entryCollision_sound {entries : List ByteArray} {i n : Nat} {data : ByteArray} {proof : List String}
    {c : ByteArray × ByteArray} (h : entryCollision entries i n data proof = some c) : Sha256Collision c.1 c.2 := by
  unfold entryCollision at h
  split at h
  · cases h
  · split at h
    · cases h
    · obtain ⟨e, he, rfl⟩ := Option.map_eq_some_iff.mp h
      have hp := List.find?_some he
      simp only [decide_eq_true_eq] at hp
      exact ⟨fun hi => hp.2 (leafInput_inj hi), hash_eq_of_sha256_eq hp.1⟩
    · rename_i hw
      cases h
      exact ⟨leafInput_ne_empty data, hash_eq_of_sha256_eq (Merkle.inclusionMember_holds nodeHash emptyRoot hw).2⟩
    · rename_i hw
      cases h
      exact leafHash_eq_nodeHash_collision (Merkle.inclusionMember_holds nodeHash emptyRoot hw).symm
    · rename_i hw
      cases h
      exact ⟨nodeInput_ne_empty _ _, hash_eq_of_sha256_eq (Merkle.inclusionMember_holds nodeHash emptyRoot hw)⟩
    · obtain ⟨e, he, rfl⟩ := Option.map_eq_some_iff.mp h
      have hp := List.find?_some he
      simp only [decide_eq_true_eq] at hp
      exact leafHash_eq_nodeHash_collision hp
    · rename_i hw
      cases h
      exact (collisionInputs_collision (Merkle.inclusionMember_holds nodeHash emptyRoot hw)).2.2

/--
Entries at any tree size. The inclusion check does not pin the tree size, so a proof can stop at an interior node and
name it as a leaf. When `log.ts` accepts a check of the leaf hash of `data` against the root of the tree over
`entries`, at any index `i` and any tree size `n`, one of two things holds. Either `data` is one of the entries, or
`entryCollision` answers two different byte strings with the same SHA-256 digest. The theorem does not say at which
index `data` is.
-/
theorem verifyInclusion_entry_any_size (entries : List ByteArray) (i n : Nat) (data : ByteArray)
    (proof : List String) (rootHex : String) (hr : rootOfHex rootHex = some (root (entries.map leafHash)))
    (h : verifyInclusion (leafHash data).1 i n proof rootHex = true) :
    data ∈ entries ∨ ∃ c, entryCollision entries i n data proof = some c ∧ Sha256Collision c.1 c.2 := by
  obtain ⟨l, p, r, hl, hp, hr', hv⟩ := verifyInclusion_parsed h
  rw [hr] at hr'; cases hr'
  have hl' : l = leafHash data := Subtype.ext (digestOf_val hl)
  subst hl'
  by_cases hmem : data ∈ entries
  · exact Or.inl hmem
  obtain ⟨w, hw, hholds⟩ := Merkle.verifyInclusion_member nodeHash emptyRoot _ i n _ p hv
  suffices hs : ∃ c, entryCollision entries i n data proof = some c by
    obtain ⟨c, hc⟩ := hs
    exact Or.inr ⟨c, hc, entryCollision_sound hc⟩
  -- an entry that `find?` looks for is in `entries`, so `find?` has an answer
  have found : ∀ (q : ByteArray → Bool) (f : ByteArray → ByteArray × ByteArray), (∃ e, e ∈ entries ∧ q e = true) →
      ∃ c, (entries.find? q).map f = some c := by
    intro q f he
    obtain ⟨e, he'⟩ := Option.isSome_iff_exists.mp (List.find?_isSome.mpr he)
    exact ⟨f e, by rw [he']; rfl⟩
  simp only [entryCollision, hp, hw]
  cases w with
  | leaf =>
    obtain ⟨e, he, heq⟩ := List.mem_map.mp hholds
    exact found _ _ ⟨e, he, decide_eq_true ⟨heq, fun hed => hmem (hed ▸ he)⟩⟩
  | nodeIsLeaf a b =>
    obtain ⟨e, he, heq⟩ := List.mem_map.mp hholds
    exact found _ _ ⟨e, he, decide_eq_true heq⟩
  | emptyRoot => exact ⟨_, rfl⟩
  | leafIsNode a b => exact ⟨_, rfl⟩
  | nodeIsEmpty a b => exact ⟨_, rfl⟩
  | collision c => exact ⟨_, rfl⟩

end AgentCustodySpec.Log
