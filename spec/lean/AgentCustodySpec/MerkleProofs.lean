/-
Proofs about the Merkle model of `Merkle.lean`.

The RFC 9162 verification loop walks the audit path from the leaf up, steering by the bits of the leaf index and of
the last index. The tree is defined top down, by splitting at the largest power of two. The proofs meet in the middle:
`down` reads the audit path from the root down, following the same split as `mth` and `path`, and
`inclusionRoot_eq_down` shows that the loop computes exactly what `down` computes, for every list of hashes. Then
completeness and soundness are proved about `down`, where they are plain structural inductions.
-/
import AgentCustodySpec.Merkle

namespace AgentCustodySpec.Merkle

/-! ## `split` -/

theorem split_eq (n : Nat) : split n = 2 ^ Nat.log2 (n - 1) := rfl

/-- For `n ≥ 2`, `split n ≤ n - 1 < 2 * split n`: the last index has the same top bit as `split n`. -/
theorem split_bounds {n : Nat} (h : 2 ≤ n) : split n ≤ n - 1 ∧ n - 1 < 2 * split n := by
  unfold split
  have h1 := Nat.log2_self_le (n := n - 1) (by omega)
  have h2 := Nat.lt_log2_self (n := n - 1)
  rw [Nat.pow_succ] at h2
  omega

variable {H : Type} (node : H → H → H) (empty : H)

/-! ## Unfolding `mth` and `path` -/

theorem mth_nil : mth node empty [] = empty := by
  rw [mth]; simp

theorem mth_single (x : H) : mth node empty [x] = x := by
  rw [mth]; simp

theorem mth_split {l : List H} (h : 2 ≤ l.length) :
    mth node empty l =
      node (mth node empty (l.take (split l.length))) (mth node empty (l.drop (split l.length))) := by
  rw [mth]; simp only [show ¬ l.length ≤ 1 by omega, dite_false]

theorem path_short {m : Nat} {l : List H} (h : l.length ≤ 1) : path node empty m l = [] := by
  rw [path]; simp only [h, dite_true]

theorem path_left {m : Nat} {l : List H} (h : 2 ≤ l.length) (hm : m < split l.length) :
    path node empty m l =
      path node empty m (l.take (split l.length)) ++ [mth node empty (l.drop (split l.length))] := by
  rw [path]; simp only [show ¬ l.length ≤ 1 by omega, dite_false, hm, ite_true]

theorem path_right {m : Nat} {l : List H} (h : 2 ≤ l.length) (hm : ¬ m < split l.length) :
    path node empty m l =
      path node empty (m - split l.length) (l.drop (split l.length)) ++
        [mth node empty (l.take (split l.length))] := by
  rw [path]; simp only [show ¬ l.length ≤ 1 by omega, dite_false, hm, ite_false]

/-! ## The audit path read from the root down -/

/--
The root that the audit path `q`, given root first, leads to from leaf `x` at index `i` of a tree of `n` leaves.
It follows the split of `mth`: the first hash is the sibling of the subtree that holds leaf `i`. `none` when `q` is
too short or too long for that leaf.
-/
def down (i n : Nat) (x : H) : List H → Option H
  | [] => if n ≤ 1 then some x else none
  | s :: q =>
    if n ≤ 1 then none
    else if i < split n then (down i (split n) x q).map (node · s)
    else (down (i - split n) (n - split n) x q).map (node s ·)

/-! ## Completeness and soundness of `down` -/

/-- The audit path of leaf `i`, read root first, leads from that leaf to the root. -/
theorem down_path (n : Nat) : ∀ (l : List H) (i : Nat) (x : H), l.length = n → l[i]? = some x →
    down node i n x (path node empty i l).reverse = some (mth node empty l) := by
  induction n using Nat.strongRecOn with
  | ind n ih =>
  intro l i x hl hx
  have hi : i < n := by
    have := (List.getElem?_eq_some_iff.mp hx).1; omega
  subst hl
  by_cases h2 : l.length ≤ 1
  · obtain ⟨d, rfl⟩ : ∃ d, l = [d] := List.length_eq_one_iff.mp (by omega)
    have : i = 0 := by simp at hi; omega
    subst this
    simp at hx
    rw [path_short node empty (by simp), mth_single]
    simp [down, hx]
  · have hn : 2 ≤ l.length := by omega
    have ⟨hk1, hk2⟩ := split_bounds (n := l.length) (by omega)
    have hk0 := split_pos l.length
    by_cases hik : i < split l.length
    · rw [path_left node empty hn (by omega), mth_split node empty hn]
      simp only [List.reverse_append, List.reverse_cons, List.reverse_nil, List.nil_append, List.cons_append]
      simp only [down, h2, ite_false, hik, ite_true]
      rw [ih (split l.length) (by omega) (l.take (split l.length)) i x (by simp; omega)
        (by rw [List.getElem?_take]; simp [hik, hx])]
      simp
    · rw [path_right node empty hn (by omega), mth_split node empty hn]
      simp only [List.reverse_append, List.reverse_cons, List.reverse_nil, List.nil_append, List.cons_append]
      simp only [down, h2, ite_false, hik]
      rw [ih (l.length - split l.length) (by omega) (l.drop (split l.length)) (i - split l.length) x (by simp)
        (by rw [List.getElem?_drop, show split l.length + (i - split l.length) = i by omega]; exact hx)]
      simp

/-! ## Collisions of the node hash -/

/-- A collision of `node`: two different pairs of children with the same node hash. -/
def IsCollision (c : (H × H) × (H × H)) : Prop := c.1 ≠ c.2 ∧ node c.1.1 c.1.2 = node c.2.1 c.2.2

/-- An injective `node` has no collision. -/
theorem not_isCollision (hinj : ∀ a b c d, node a b = node c d → a = c ∧ b = d) (c : (H × H) × (H × H)) :
    ¬ IsCollision node c := by
  rintro ⟨hne, he⟩
  obtain ⟨h1, h2⟩ := hinj _ _ _ _ he
  exact hne (Prod.ext h1 h2)

/--
One level of a walk down the tree. `u` is the pair of children that the proof gives, and `v` is the pair of children
of the tree's node. When they are the same pair, the walk goes on with `next`. When they are different pairs with the
same node hash, they are a collision.
-/
def collisionAt [DecidableEq H] (u v : H × H) (next : Option ((H × H) × (H × H))) : Option ((H × H) × (H × H)) :=
  if u = v then next else if node u.1 u.2 = node v.1 v.2 then some (u, v) else none

theorem collisionAt_isCollision [DecidableEq H] {u v : H × H} {next : Option ((H × H) × (H × H))}
    {c : (H × H) × (H × H)} (hn : ∀ c, next = some c → IsCollision node c)
    (h : collisionAt node u v next = some c) : IsCollision node c := by
  unfold collisionAt at h
  split at h
  · exact hn c h
  · split at h
    · cases h; exact ⟨by assumption, by assumption⟩
    · cases h

/--
The collision extractor for `down`. It walks the audit path `q`, root first, beside the tree `l`. At each level it
compares the two children that the proof leads to with the two children of the tree's node, and it answers the first
pair of different children with the same node hash.
-/
def downCollision [DecidableEq H] (i : Nat) (x : H) : List H → List H → Option ((H × H) × (H × H))
  | [], _ => none
  | s :: q, l =>
    if l.length ≤ 1 then none
    else if i < split l.length then
      match down node i (split l.length) x q with
      | none => none
      | some r =>
        collisionAt node (r, s) (mth node empty (l.take (split l.length)), mth node empty (l.drop (split l.length)))
          (downCollision i x q (l.take (split l.length)))
    else
      match down node (i - split l.length) (l.length - split l.length) x q with
      | none => none
      | some r =>
        collisionAt node (s, r) (mth node empty (l.take (split l.length)), mth node empty (l.drop (split l.length)))
          (downCollision (i - split l.length) x q (l.drop (split l.length)))

/-- Each answer of `downCollision` is a collision. This needs no hypothesis. -/
theorem downCollision_isCollision [DecidableEq H] : ∀ (q l : List H) (i : Nat) (x : H) (c : (H × H) × (H × H)),
    downCollision node empty i x q l = some c → IsCollision node c := by
  intro q
  induction q with
  | nil => intro l i x c h; simp [downCollision] at h
  | cons s q ih =>
    intro l i x c h
    simp only [downCollision] at h
    split at h
    · cases h
    · split at h
      · split at h
        · cases h
        · exact collisionAt_isCollision node (fun c hc => ih _ _ _ c hc) h
      · split at h
        · cases h
        · exact collisionAt_isCollision node (fun c hc => ih _ _ _ c hc) h

/--
Soundness of `down`, with no assumption on the node hash. A list of hashes that `down` takes from `x` to the root of
the tree `l` puts `x` at index `i` of `l` and is exactly the audit path of `i`, or `downCollision` answers a collision.
-/
theorem down_sound_or_collision [DecidableEq H] :
    ∀ (q l : List H) (i : Nat) (x : H), i < l.length →
      down node i l.length x q = some (mth node empty l) →
      (l[i]? = some x ∧ q = (path node empty i l).reverse) ∨ ∃ c, downCollision node empty i x q l = some c := by
  intro q
  induction q with
  | nil =>
    intro l i x hi h
    left
    by_cases h2 : l.length ≤ 1
    · obtain ⟨d, rfl⟩ : ∃ d, l = [d] := List.length_eq_one_iff.mp (by omega)
      have : i = 0 := by simp at hi; omega
      subst this
      simp [down, mth_single] at h
      simp [h, path_short node empty (show [d].length ≤ 1 by simp)]
    · simp [down, h2] at h
  | cons s q ih =>
    intro l i x hi h
    by_cases h2 : l.length ≤ 1
    · simp [down, h2] at h
    have hn : 2 ≤ l.length := by omega
    have ⟨hk1, hk2⟩ := split_bounds (n := l.length) (by omega)
    have hk0 := split_pos l.length
    rw [mth_split node empty hn] at h
    by_cases hik : i < split l.length
    · simp only [down, h2, hik, ite_true, ite_false, Option.map_eq_some_iff] at h
      obtain ⟨r, hr, he⟩ := h
      simp only [downCollision, h2, hik, ite_true, ite_false, hr, collisionAt]
      by_cases hp : (r, s) = (mth node empty (l.take (split l.length)), mth node empty (l.drop (split l.length)))
      · simp only [hp, ite_true]
        obtain ⟨rfl, rfl⟩ := Prod.mk.inj hp
        rcases ih (l.take (split l.length)) i x (by simp; omega)
          (by rw [List.length_take, Nat.min_eq_left (by omega)]; exact hr) with this | hc
        · left
          refine ⟨?_, ?_⟩
          · rw [← this.1, List.getElem?_take]; simp [hik]
          · rw [path_left node empty hn hik, this.2]; simp
        · exact Or.inr hc
      · right; simp [hp, he]
    · simp only [down, h2, hik, ite_false, Option.map_eq_some_iff] at h
      obtain ⟨r, hr, he⟩ := h
      simp only [downCollision, h2, hik, ite_false, hr, collisionAt]
      by_cases hp : (s, r) = (mth node empty (l.take (split l.length)), mth node empty (l.drop (split l.length)))
      · simp only [hp, ite_true]
        obtain ⟨rfl, rfl⟩ := Prod.mk.inj hp
        rcases ih (l.drop (split l.length)) (i - split l.length) x (by simp; omega)
          (by rw [List.length_drop]; exact hr) with this | hc
        · left
          refine ⟨?_, ?_⟩
          · rw [← this.1, List.getElem?_drop, show split l.length + (i - split l.length) = i by omega]
          · rw [path_right node empty hn hik, this.2]; simp
        · exact Or.inr hc
      · right; simp [hp, he]

/--
Corollary of `down_sound_or_collision`, for an injective node hash: a list of hashes that `down` takes from `x` to the
root of the tree `l` puts `x` at index `i` of `l`, and is exactly the audit path of `i`.
-/
theorem down_sound (hinj : ∀ a b c d, node a b = node c d → a = c ∧ b = d) :
    ∀ (q l : List H) (i : Nat) (x : H), i < l.length →
      down node i l.length x q = some (mth node empty l) → l[i]? = some x ∧ q = (path node empty i l).reverse := by
  classical
  intro q l i x hi h
  rcases down_sound_or_collision node empty q l i x hi h with hs | ⟨c, hc⟩
  · exact hs
  · exact absurd (downCollision_isCollision node empty q l i x c hc) (not_isCollision node hinj c)

/-! ## The verification loop -/

theorem strip_eq (fn sn : Nat) :
    strip fn sn = if fn % 2 = 0 ∧ fn ≠ 0 then strip (fn / 2) (sn / 2) else (fn, sn) := by
  rw [strip]

theorem strip_odd {fn sn : Nat} (h : fn % 2 = 1) : strip fn sn = (fn, sn) := by
  rw [strip_eq]; simp [h]

/-- A power of two strips to one. -/
theorem strip_pow (b : Nat) : strip (2 ^ b) (2 ^ b) = (1, 1) := by
  induction b with
  | zero => rw [strip_eq]; simp
  | succ b ih =>
    rw [strip_eq, Nat.pow_succ]
    have := Nat.two_pow_pos b
    simp only [show 2 ^ b * 2 % 2 = 0 by omega, show 2 ^ b * 2 ≠ 0 by omega, ne_eq, not_false_eq_true,
      and_self, ite_true, show 2 ^ b * 2 / 2 = 2 ^ b by omega, ih]

/--
Stripping `f + 2^b` takes off the same factors of two as stripping `f`, when `0 < f < 2^b`: the extra top bit rides
along, one place lower each time.
-/
theorem strip_top (b : Nat) : ∀ f, 0 < f → f < 2 ^ b →
    ∃ g c, strip f f = (g, g) ∧ strip (f + 2 ^ b) (f + 2 ^ b) = (g + 2 ^ c, g + 2 ^ c) ∧
      g % 2 = 1 ∧ 0 < c ∧ g < 2 ^ c := by
  induction b with
  | zero => intro f h0 h1; simp at h1; omega
  | succ b ih =>
    intro f h0 h1
    rw [Nat.pow_succ] at h1 ⊢
    have hb := Nat.two_pow_pos b
    by_cases hf : f % 2 = 1
    · refine ⟨f, b + 1, strip_odd hf, ?_, hf, by omega, by rw [Nat.pow_succ]; omega⟩
      rw [strip_odd (by omega), Nat.pow_succ]
    · have hb1 : 1 ≤ b := by
        rcases b with _ | b
        · simp at h1; omega
        · omega
      obtain ⟨g, c, h1', h2', h3', h4', h5'⟩ := ih (f / 2) (by omega) (by omega)
      refine ⟨g, c, ?_, ?_, h3', h4', h5'⟩
      · rw [strip_eq]; simp only [show f % 2 = 0 by omega, show f ≠ 0 by omega, ne_eq, not_false_eq_true,
          and_self, ite_true, h1']
      · rw [strip_eq]
        simp only [show (f + 2 ^ b * 2) % 2 = 0 by omega, show f + 2 ^ b * 2 ≠ 0 by omega, ne_eq,
          not_false_eq_true, and_self, ite_true, show (f + 2 ^ b * 2) / 2 = f / 2 + 2 ^ b by omega, h2']

/-- With no hash left, the loop answers `r` exactly when `sn` is 0. -/
theorem inclusionRoot_nil (fn sn : Nat) (r : H) :
    inclusionRoot node fn sn r [] = if sn = 0 then some r else none := by
  simp [inclusionRoot]

/-- With `sn` at 0, a hash left over is refused. -/
theorem inclusionRoot_zero (fn : Nat) (r p : H) (ps : List H) : inclusionRoot node fn 0 r (p :: ps) = none := by
  simp [inclusionRoot]

theorem inclusionRoot_zero_append (fn : Nat) (r s : H) (ps : List H) :
    inclusionRoot node fn 0 r (ps ++ [s]) = none := by
  cases ps <;> simp [inclusionRoot]

/--
The leaf is in the left subtree, of `2^b` leaves, and the tree's last index `sn` is in `[2^b, 2^(b+1))`. Then the loop
runs over the left subtree as if the tree ended there, at last index `2^b - 1`, and the last hash is the right sibling.
-/
theorem inclusionRoot_left (s : H) : ∀ (ps : List H) (b fn sn : Nat) (r : H),
    fn < 2 ^ b → 2 ^ b ≤ sn → sn < 2 ^ (b + 1) →
    inclusionRoot node fn sn r (ps ++ [s]) = (inclusionRoot node fn (2 ^ b - 1) r ps).map (node · s) := by
  intro ps
  induction ps with
  | nil =>
    intro b fn sn r h1 h2 h3
    rw [Nat.pow_succ] at h3
    rcases b with _ | b
    · simp at h1 h2 h3
      have : sn = 1 := by omega
      subst h1; subst this
      simp [inclusionRoot]
    · rw [Nat.pow_succ] at h1 h2 h3 ⊢
      have hb := Nat.two_pow_pos b
      have hfs : fn ≠ sn := by omega
      simp only [List.nil_append, inclusionRoot, show sn ≠ 0 by omega, ite_false, hfs, or_false,
        show 2 ^ b * 2 - 1 ≠ 0 by omega, Option.map_none]
      split
      · rename_i hodd
        rw [strip_odd hodd]; simp only [show sn / 2 ≠ 0 by omega, ite_false]
      · simp only [show sn / 2 ≠ 0 by omega, ite_false]
  | cons p ps ih =>
    intro b fn sn r h1 h2 h3
    rw [Nat.pow_succ] at h3
    rcases b with _ | b
    · simp at h1 h2 h3
      have : sn = 1 := by omega
      subst h1; subst this
      simp [inclusionRoot, inclusionRoot_zero_append]
    · rw [Nat.pow_succ] at h1 h2 h3 ⊢
      have hb := Nat.two_pow_pos b
      have hfs : fn ≠ sn := by omega
      simp only [List.cons_append, inclusionRoot, show sn ≠ 0 by omega, ite_false, hfs, or_false,
        show 2 ^ b * 2 - 1 ≠ 0 by omega]
      by_cases hodd : fn % 2 = 1
      · simp only [hodd, true_or, ite_true, strip_odd hodd]
        rw [ih b (fn / 2) (sn / 2) (node p r) (by omega) (by omega) (by rw [Nat.pow_succ]; omega),
          show (2 ^ b * 2 - 1) / 2 = 2 ^ b - 1 by omega]
      · have : ¬ fn = 2 ^ b * 2 - 1 := by omega
        simp only [hodd, false_or, this, ite_false]
        rw [ih b (fn / 2) (sn / 2) (node r p) (by omega) (by omega) (by rw [Nat.pow_succ]; omega),
          show (2 ^ b * 2 - 1) / 2 = 2 ^ b - 1 by omega]

/--
The leaf is in the right subtree. Its index and the last index both carry the top bit `2^b`, which the right subtree
does not see. Then the loop runs over the right subtree as if that bit were not there, and the last hash is the left
sibling.
-/
theorem inclusionRoot_right (s : H) : ∀ (ps : List H) (b fn sn : Nat) (r : H), fn ≤ sn → sn < 2 ^ b →
    inclusionRoot node (fn + 2 ^ b) (sn + 2 ^ b) r (ps ++ [s]) = (inclusionRoot node fn sn r ps).map (node s ·) := by
  intro ps
  induction ps with
  | nil =>
    intro b fn sn r h1 h2
    have hb := Nat.two_pow_pos b
    by_cases hs : sn = 0
    · subst hs
      have : fn = 0 := by omega
      subst this
      simp [inclusionRoot, strip_pow]
    · rcases b with _ | b
      · simp at h2; omega
      rw [Nat.pow_succ] at h2 ⊢
      have hb := Nat.two_pow_pos b
      simp only [List.nil_append, inclusionRoot, show sn + 2 ^ b * 2 ≠ 0 by omega, ite_false, hs, Option.map_none]
      by_cases hodd : fn % 2 = 1
      · simp only [show (fn + 2 ^ b * 2) % 2 = 1 by omega, true_or, ite_true,
          strip_odd (show (fn + 2 ^ b * 2) % 2 = 1 by omega)]
        simp only [show (sn + 2 ^ b * 2) / 2 ≠ 0 by omega, ite_false]
      · by_cases he : fn = sn
        · subst he
          obtain ⟨g, c, -, h2', -, h4', -⟩ := strip_top (b + 1) fn (by omega) (by rw [Nat.pow_succ]; omega)
          rw [Nat.pow_succ] at h2'
          have hc := Nat.two_pow_pos c
          simp only [ite_true, or_true, h2']
          rcases c with _ | c
          · omega
          · rw [Nat.pow_succ]; simp only [show (g + 2 ^ c * 2) / 2 ≠ 0 by have := Nat.two_pow_pos c; omega, ite_false]
        · simp only [show ¬ (fn + 2 ^ b * 2) % 2 = 1 by omega, show ¬ fn + 2 ^ b * 2 = sn + 2 ^ b * 2 by omega,
            or_self, ite_false, show (sn + 2 ^ b * 2) / 2 ≠ 0 by omega]
  | cons p ps ih =>
    intro b fn sn r h1 h2
    have hb := Nat.two_pow_pos b
    by_cases hs : sn = 0
    · subst hs
      have : fn = 0 := by omega
      subst this
      simp [inclusionRoot, strip_pow, inclusionRoot_zero_append]
    · rcases b with _ | b
      · simp at h2; omega
      rw [Nat.pow_succ] at h2 ⊢
      have hb := Nat.two_pow_pos b
      simp only [List.cons_append, inclusionRoot, show sn + 2 ^ b * 2 ≠ 0 by omega, ite_false, hs]
      by_cases hodd : fn % 2 = 1
      · simp only [show (fn + 2 ^ b * 2) % 2 = 1 by omega, hodd, true_or, ite_true,
          strip_odd (show (fn + 2 ^ b * 2) % 2 = 1 by omega), strip_odd hodd]
        rw [show (fn + 2 ^ b * 2) / 2 = fn / 2 + 2 ^ b by omega, show (sn + 2 ^ b * 2) / 2 = sn / 2 + 2 ^ b by omega,
          ih b (fn / 2) (sn / 2) (node p r) (by omega) (by omega)]
      · by_cases he : fn = sn
        · subst he
          obtain ⟨g, c, h1', h2', h3', h4', h5'⟩ := strip_top (b + 1) fn (by omega) (by rw [Nat.pow_succ]; omega)
          rw [Nat.pow_succ] at h2'
          simp only [ite_true, or_true, h1', h2']
          rcases c with _ | c
          · omega
          · rw [Nat.pow_succ] at h5' ⊢
            rw [show (g + 2 ^ c * 2) / 2 = g / 2 + 2 ^ c by omega,
              ih c (g / 2) (g / 2) (node p r) (by omega) (by omega)]
        · simp only [show ¬ (fn + 2 ^ b * 2) % 2 = 1 by omega, show ¬ fn + 2 ^ b * 2 = sn + 2 ^ b * 2 by omega,
            hodd, he, or_self, ite_false]
          rw [show (fn + 2 ^ b * 2) / 2 = fn / 2 + 2 ^ b by omega, show (sn + 2 ^ b * 2) / 2 = sn / 2 + 2 ^ b by omega,
            ih b (fn / 2) (sn / 2) (node r p) (by omega) (by omega)]

/--
The RFC 9162 loop computes what `down` computes: for every leaf index inside the tree and every list of hashes, given
leaf first to the loop and root first to `down`.
-/
theorem inclusionRoot_eq_down : ∀ (q : List H) (i n : Nat) (x : H), i < n →
    inclusionRoot node i (n - 1) x q.reverse = down node i n x q := by
  intro q
  induction q with
  | nil =>
    intro i n x hi
    simp only [List.reverse_nil, inclusionRoot_nil, down]
    by_cases h : n ≤ 1 <;> simp [h] <;> omega
  | cons s q ih =>
    intro i n x hi
    rw [List.reverse_cons]
    by_cases h2 : n ≤ 1
    · rw [show n - 1 = 0 by omega, inclusionRoot_zero_append]; simp [down, h2]
    have ⟨hk1, hk2⟩ := split_bounds (n := n) (by omega)
    have hk0 := split_pos n
    simp only [down, h2, ite_false]
    by_cases hik : i < split n
    · simp only [hik, ite_true]
      rw [inclusionRoot_left node s q.reverse (Nat.log2 (n - 1)) i (n - 1) x (by rw [← split_eq]; omega)
        (by rw [← split_eq]; omega) (by rw [Nat.pow_succ, ← split_eq]; omega), ← split_eq, ih i (split n) x hik]
    · simp only [hik, ite_false]
      have hr := inclusionRoot_right node s q.reverse (Nat.log2 (n - 1)) (i - split n) (n - 1 - split n) x
        (by omega) (by rw [← split_eq]; omega)
      rw [← split_eq, show i - split n + split n = i by omega, show n - 1 - split n + split n = n - 1 by omega,
        show n - 1 - split n = n - split n - 1 by omega] at hr
      rw [hr, ih (i - split n) (n - split n) x (by omega)]

/-! ## Completeness and soundness of `verifyInclusion` -/

/-- Completeness: the audit path of every leaf verifies against the tree's root. -/
theorem verifyInclusion_complete [DecidableEq H] (l : List H) (i : Nat) (x : H) (hx : l[i]? = some x) :
    verifyInclusion node x i l.length (path node empty i l) (mth node empty l) = true := by
  have hi : i < l.length := (List.getElem?_eq_some_iff.mp hx).1
  have := inclusionRoot_eq_down node (path node empty i l).reverse i l.length x hi
  rw [List.reverse_reverse] at this
  simp [verifyInclusion, hi, this, down_path node empty l.length l i x rfl hx]

/--
The collision extractor for `verifyInclusion`: `downCollision` on the proof, read root first. It is a program. Given
the tree `l` and a proof for leaf `x` at index `i`, it answers two different pairs of children with the same node hash,
or `none`.
-/
def inclusionCollision [DecidableEq H] (l : List H) (i : Nat) (x : H) (p : List H) : Option ((H × H) × (H × H)) :=
  downCollision node empty i x p.reverse l

/-- Each answer of `inclusionCollision` is a collision. This needs no hypothesis. -/
theorem inclusionCollision_isCollision [DecidableEq H] {l : List H} {i : Nat} {x : H} {p : List H}
    {c : (H × H) × (H × H)} (h : inclusionCollision node empty l i x p = some c) : IsCollision node c :=
  downCollision_isCollision node empty _ _ _ _ c h

/--
Soundness, with no assumption on the node hash. When `verifyInclusion` accepts a proof against the root of the tree
`l`, one of two things holds. Either the leaf is at index `i` of `l` and the proof is exactly the audit path of `i`, or
`inclusionCollision` answers a collision of `node`.

For SHA-256 this reads: from an accepted proof for a leaf that is not at index `i`, or from an accepted proof that is
not the audit path, the extractor computes two different inputs to `nodeHash` with the same digest.
-/
theorem verifyInclusion_sound_or_collision [DecidableEq H] (l : List H) (i : Nat) (x : H) (p : List H)
    (h : verifyInclusion node x i l.length p (mth node empty l) = true) :
    (l[i]? = some x ∧ p = path node empty i l) ∨
      ∃ c, inclusionCollision node empty l i x p = some c ∧ IsCollision node c := by
  simp only [verifyInclusion, Bool.and_eq_true, decide_eq_true_eq, beq_iff_eq] at h
  obtain ⟨hi, h⟩ := h
  have e := inclusionRoot_eq_down node p.reverse i l.length x hi
  rw [List.reverse_reverse, h] at e
  rcases down_sound_or_collision node empty p.reverse l i x hi e.symm with ⟨h1, h2⟩ | ⟨c, hc⟩
  · exact Or.inl ⟨h1, by rw [← List.reverse_reverse p, h2, List.reverse_reverse]⟩
  · exact Or.inr ⟨c, hc, inclusionCollision_isCollision node empty hc⟩

/--
Corollary of `verifyInclusion_sound_or_collision`, for an injective node hash: a proof that `verifyInclusion` accepts
against the root of the tree `l` puts the leaf at index `i` of `l`, and is exactly the audit path of `i`.

An abstract hash type can have an injective `node`. SHA-256 cannot: it maps 65-byte inputs to 32 bytes. For the log's
hash, use `verifyInclusion_sound_or_collision`.
-/
theorem verifyInclusion_sound [DecidableEq H] (hinj : ∀ a b c d, node a b = node c d → a = c ∧ b = d)
    (l : List H) (i : Nat) (x : H) (p : List H)
    (h : verifyInclusion node x i l.length p (mth node empty l) = true) :
    l[i]? = some x ∧ p = path node empty i l := by
  rcases verifyInclusion_sound_or_collision node empty l i x p h with hs | ⟨c, -, hc⟩
  · exact hs
  · exact absurd hc (not_isCollision node hinj c)

/-! ## Any tree size -/

/--
What `downMember` answers about a leaf `x` and a tree `l`, when the tree size of the proof is possibly not the size of
`l`. `Member.Holds` gives the statement of each case.
-/
inductive Member (H : Type) where
  /-- `x` is a leaf of `l`. -/
  | leaf : Member H
  /-- `l` is empty and `x` is the empty tree's root. -/
  | emptyRoot : Member H
  /-- `x` is the node hash of `a` and `b`: the proof names an interior node of `l` as a leaf. -/
  | leafIsNode (a b : H) : Member H
  /-- The node hash of `a` and `b` is the empty tree's root. -/
  | nodeIsEmpty (a b : H) : Member H
  /-- The node hash of `a` and `b` is a leaf of `l`. -/
  | nodeIsLeaf (a b : H) : Member H
  /-- A collision of `node`. -/
  | collision (c : (H × H) × (H × H)) : Member H
  deriving DecidableEq

/-- The statement of each answer of `downMember`, for the tree `l` and the leaf `x`. -/
def Member.Holds (l : List H) (x : H) : Member H → Prop
  | .leaf => x ∈ l
  | .emptyRoot => l = [] ∧ x = empty
  | .leafIsNode a b => node a b = x
  | .nodeIsEmpty a b => node a b = empty
  | .nodeIsLeaf a b => node a b ∈ l
  | .collision c => IsCollision node c

/-- An answer for a part of the tree that is not empty is an answer for the tree. -/
theorem Member.Holds.mono {l' l : List H} {x : H} {w : Member H} (hsub : ∀ y, y ∈ l' → y ∈ l) (hne : l' ≠ [])
    (h : w.Holds node empty l' x) : w.Holds node empty l x := by
  cases w with
  | leaf => exact hsub _ h
  | emptyRoot => exact absurd h.1 hne
  | leafIsNode a b => exact h
  | nodeIsEmpty a b => exact h
  | nodeIsLeaf a b => exact hsub _ h
  | collision c => exact h

/--
One level of the walk of `downMember`. `u` is the pair of children that the proof gives, beside the tree `l`. A tree of
0 or 1 leaves has no node there: the answer is the node hash that is equal to the empty tree's root or to the leaf. In
a larger tree, the same pair as the tree's node goes on with `next`, and another pair with the same node hash is a
collision.
-/
def memberAt [DecidableEq H] (u : H × H) (l : List H) (next : Option (Member H)) : Option (Member H) :=
  if l.length = 0 then (if node u.1 u.2 = empty then some (.nodeIsEmpty u.1 u.2) else none)
  else if l.length = 1 then (if node u.1 u.2 ∈ l then some (.nodeIsLeaf u.1 u.2) else none)
  else collisionAtMember u (mth node empty (l.take (split l.length)), mth node empty (l.drop (split l.length))) next
where
  /-- As `collisionAt`, with the answer type of `downMember`. -/
  collisionAtMember (u v : H × H) (next : Option (Member H)) : Option (Member H) :=
    if u = v then next else if node u.1 u.2 = node v.1 v.2 then some (.collision (u, v)) else none

/--
The extractor for a proof at any tree size `n`. It walks the audit path `q`, root first, beside the tree `l`, as
`downCollision` does. It answers which case of `Member` it finds, with the values of that case, or `none`.
-/
def downMember [DecidableEq H] (i n : Nat) (x : H) : List H → List H → Option (Member H)
  | [], l =>
    if l.length = 0 then (if x = empty then some .emptyRoot else none)
    else if l.length = 1 then (if x ∈ l then some .leaf else none)
    else if node (mth node empty (l.take (split l.length))) (mth node empty (l.drop (split l.length))) = x then
      some (.leafIsNode (mth node empty (l.take (split l.length))) (mth node empty (l.drop (split l.length))))
    else none
  | s :: q, l =>
    if n ≤ 1 then none
    else if i < split n then
      match down node i (split n) x q with
      | none => none
      | some r => memberAt node empty (r, s) l (downMember i (split n) x q (l.take (split l.length)))
    else
      match down node (i - split n) (n - split n) x q with
      | none => none
      | some r =>
        memberAt node empty (s, r) l (downMember (i - split n) (n - split n) x q (l.drop (split l.length)))

theorem take_split_sub {l : List H} (hn : 2 ≤ l.length) :
    (∀ y, y ∈ l.take (split l.length) → y ∈ l) ∧ l.take (split l.length) ≠ [] := by
  have hk0 := split_pos l.length
  refine ⟨fun y hy => List.mem_of_mem_take hy, ?_⟩
  intro e
  have := congrArg List.length e
  simp only [List.length_take, List.length_nil] at this
  omega

theorem drop_split_sub {l : List H} (hn : 2 ≤ l.length) :
    (∀ y, y ∈ l.drop (split l.length) → y ∈ l) ∧ l.drop (split l.length) ≠ [] := by
  have := split_lt hn
  refine ⟨fun y hy => List.mem_of_mem_drop hy, ?_⟩
  intro e
  have := congrArg List.length e
  simp only [List.length_drop, List.length_nil] at this
  omega

theorem memberAt_holds [DecidableEq H] {u : H × H} {l : List H} {x : H} {next : Option (Member H)} {w : Member H}
    (hn : 2 ≤ l.length → ∀ w, next = some w → w.Holds node empty l x)
    (h : memberAt node empty u l next = some w) : w.Holds node empty l x := by
  unfold memberAt at h
  split at h
  · split at h
    · cases h; assumption
    · cases h
  · split at h
    · split at h
      · cases h; assumption
      · cases h
    · unfold memberAt.collisionAtMember at h
      split at h
      · exact hn (by omega) w h
      · split at h
        · cases h; exact ⟨by assumption, by assumption⟩
        · cases h

/-- Each answer of `downMember` holds. This needs no hypothesis. -/
theorem downMember_holds [DecidableEq H] : ∀ (q l : List H) (i n : Nat) (x : H) (w : Member H),
    downMember node empty i n x q l = some w → w.Holds node empty l x := by
  intro q
  induction q with
  | nil =>
    intro l i n x w h
    simp only [downMember] at h
    split at h
    · split at h
      · cases h; exact ⟨List.eq_nil_of_length_eq_zero (by assumption), by assumption⟩
      · cases h
    · split at h
      · split at h
        · cases h; assumption
        · cases h
      · split at h
        · cases h; assumption
        · cases h
  | cons s q ih =>
    intro l i n x w h
    simp only [downMember] at h
    split at h
    · cases h
    · split at h
      · split at h
        · cases h
        · exact memberAt_holds node empty
            (fun hn w hw => (ih _ _ _ _ w hw).mono node empty (take_split_sub hn).1 (take_split_sub hn).2) h
      · split at h
        · cases h
        · exact memberAt_holds node empty
            (fun hn w hw => (ih _ _ _ _ w hw).mono node empty (drop_split_sub hn).1 (drop_split_sub hn).2) h

theorem memberAt_some [DecidableEq H] {u : H × H} {l : List H} {next : Option (Member H)}
    (he : node u.1 u.2 = mth node empty l)
    (hn : 2 ≤ l.length → u = (mth node empty (l.take (split l.length)), mth node empty (l.drop (split l.length))) →
      ∃ w, next = some w) :
    ∃ w, memberAt node empty u l next = some w := by
  unfold memberAt
  by_cases h0 : l.length = 0
  · rw [List.eq_nil_of_length_eq_zero h0, mth_nil] at he
    simp [h0, he]
  by_cases h1 : l.length = 1
  · obtain ⟨d, rfl⟩ := List.length_eq_one_iff.mp h1
    rw [mth_single] at he
    simp [he]
  rw [mth_split node empty (by omega)] at he
  simp only [h0, h1, ite_false, memberAt.collisionAtMember, he, ite_true]
  split
  · exact hn (by omega) (by assumption)
  · exact ⟨_, rfl⟩

/--
When `down` takes `x` to the root of the tree `l`, at any index `i` and any tree size `n`, `downMember` has an answer.
-/
theorem down_member [DecidableEq H] : ∀ (q l : List H) (i n : Nat) (x : H),
    down node i n x q = some (mth node empty l) → ∃ w, downMember node empty i n x q l = some w := by
  intro q
  induction q with
  | nil =>
    intro l i n x h
    simp only [down] at h
    split at h
    · cases h
      simp only [downMember]
      by_cases h0 : l.length = 0
      · rw [List.eq_nil_of_length_eq_zero h0, mth_nil]; simp
      by_cases h1 : l.length = 1
      · obtain ⟨d, rfl⟩ := List.length_eq_one_iff.mp h1
        rw [mth_single]; simp
      simp [h0, h1, ← mth_split node empty (show 2 ≤ l.length by omega)]
    · cases h
  | cons s q ih =>
    intro l i n x h
    simp only [down] at h
    split at h
    · cases h
    rename_i h2
    split at h
    · rename_i hik
      obtain ⟨r, hr, he⟩ := Option.map_eq_some_iff.mp h
      simp only [downMember, h2, hik, ite_true, ite_false, hr]
      refine memberAt_some node empty he (fun _ hu => ?_)
      rw [(Prod.mk.inj hu).1] at hr
      exact ih _ _ _ _ hr
    · rename_i hik
      obtain ⟨r, hr, he⟩ := Option.map_eq_some_iff.mp h
      simp only [downMember, h2, hik, ite_false, hr]
      refine memberAt_some node empty he (fun _ hu => ?_)
      rw [(Prod.mk.inj hu).2] at hr
      exact ih _ _ _ _ hr

/--
The extractor for `verifyInclusion` at any index `i` and any tree size `n`: `downMember` on the proof, read root first.
It is a program.
-/
def inclusionMember [DecidableEq H] (l : List H) (i n : Nat) (x : H) (p : List H) : Option (Member H) :=
  downMember node empty i n x p.reverse l

/-- Each answer of `inclusionMember` holds. This needs no hypothesis. -/
theorem inclusionMember_holds [DecidableEq H] {l : List H} {i n : Nat} {x : H} {p : List H} {w : Member H}
    (h : inclusionMember node empty l i n x p = some w) : w.Holds node empty l x :=
  downMember_holds node empty _ _ _ _ _ w h

/--
Any index `i` and any tree size `n`, also a size that is not `l.length`. When `verifyInclusion` accepts a proof for `x`
against the root of the tree `l`, `inclusionMember` has an answer, and the answer holds. The answer is one of these:
`x` is a leaf of `l`; `l` is empty and `x` is the empty tree's root; `x` is the node hash of two values that the
answer gives; the node hash of two values that the answer gives is the empty tree's root or a leaf of `l`; or two
different pairs of children that the answer gives have the same node hash.
-/
theorem verifyInclusion_member [DecidableEq H] (l : List H) (i n : Nat) (x : H) (p : List H)
    (h : verifyInclusion node x i n p (mth node empty l) = true) :
    ∃ w, inclusionMember node empty l i n x p = some w ∧ w.Holds node empty l x := by
  simp only [verifyInclusion, Bool.and_eq_true, decide_eq_true_eq, beq_iff_eq] at h
  obtain ⟨hi, h⟩ := h
  have e := inclusionRoot_eq_down node p.reverse i n x hi
  rw [List.reverse_reverse, h] at e
  obtain ⟨w, hw⟩ := down_member node empty p.reverse l i n x e.symm
  exact ⟨w, hw, inclusionMember_holds node empty hw⟩

end AgentCustodySpec.Merkle
