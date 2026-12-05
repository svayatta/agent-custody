/-
The axioms behind each theorem that README.md lists. `check-axioms.sh` runs this file and fails when any theorem
depends on an axiom other than Lean's standard three, `propext`, `Classical.choice` and `Quot.sound`: an unfinished proof
shows as `sorryAx`, `native_decide` as `Lean.ofReduceBool`, and a new `axiom` by its name.
-/
import AgentCustodySpec

#print axioms AgentCustodySpec.Sha256.hash_size
#print axioms AgentCustodySpec.Merkle.verifyInclusion_complete
#print axioms AgentCustodySpec.Merkle.inclusionCollision_isCollision
#print axioms AgentCustodySpec.Merkle.verifyInclusion_sound_or_collision
#print axioms AgentCustodySpec.Merkle.verifyInclusion_sound
#print axioms AgentCustodySpec.Merkle.inclusionMember_holds
#print axioms AgentCustodySpec.Merkle.verifyInclusion_member
#print axioms AgentCustodySpec.Merkle.inclusionRoot_eq_down
#print axioms AgentCustodySpec.Merkle.iterC_eq_downC
#print axioms AgentCustodySpec.Merkle.consistencyCollision_isCollision
#print axioms AgentCustodySpec.Merkle.verifyConsistency_sound_or_collision
#print axioms AgentCustodySpec.Merkle.verifyConsistency_sound
#print axioms AgentCustodySpec.Log.nodeInput_inj
#print axioms AgentCustodySpec.Log.leafInput_ne_nodeInput
#print axioms AgentCustodySpec.Log.collisionInputs_collision
#print axioms AgentCustodySpec.Log.verifyInclusion_parsed
#print axioms AgentCustodySpec.Log.inclusionCollision_sound
#print axioms AgentCustodySpec.Log.verifyInclusion_sound_or_collision
#print axioms AgentCustodySpec.Log.verifyInclusion_complete
#print axioms AgentCustodySpec.Log.consistencyCollision_sound
#print axioms AgentCustodySpec.Log.verifyConsistency_sound_or_collision
#print axioms AgentCustodySpec.Log.leafHash_inj_or_collision
#print axioms AgentCustodySpec.Log.leafHash_eq_nodeHash_collision
#print axioms AgentCustodySpec.Log.verifyInclusion_entry
#print axioms AgentCustodySpec.Log.entryCollision_sound
#print axioms AgentCustodySpec.Log.verifyInclusion_entry_any_size
