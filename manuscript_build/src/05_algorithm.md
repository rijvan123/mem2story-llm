## Algorithm

| **Algorithm 1.** Acquisition, integrity check, gap and tamper detection, evidence-fact extraction, preservation and pseudonymisation.
| **Input:** incident *u* with acquired items *A*~u~; benign quantile tables *Q* fitted on the training period; HMAC key *K*; ledger *L*. **Output:** evidence facts *F*~u~.
| 1 **for each** item *a* ∈ *A*~u~ **do** *d*(*a*) ← SHA-256(*a*); *L*.append(acquire, *d*(*a*), actor = pseudonym)
| 2     **if** SHA-256(read-only copy of *a*) ≠ *d*(*a*) **then** quarantine *a*; re-acquire once; **if** still unequal, exclude *a* and log it
| 3 store *A*~u~ in the write-once store
| 4 *G* ← gap and tamper flags: events 1102 or 104 and the events missing before them; silent channels; Sysmon or audit-policy changes; out-of-order windows; memory cross-view mismatch; packing indicators
| 5 E1 events ← fields on the allow-list only; user, host and IP ← HMAC-SHA-256(*K*, kind ‖ NFKC-lower(value)), first 64 bits
| 6 E1 → 60 s windows of counts and field statistics; E2 → 55 memory features; E3 → 2,381 PE features
| 7 **for each** feature *j* outside a masked group **do**
| 8     *q*~j~ ← mid-rank quantile of *v*~j~ in *Q*~j~
| 9     **if** *q*~j~ < 0.05 **or** *q*~j~ > 0.95 **or** *j* ∈ always-report list **then** add *j* to candidates with rank |*q*~j~ − 0.5|
| 10 *F*~u~ ← top (40 − \|*G*\|) candidates as observed facts, plus one gap or tamper fact per flag in *G*
| 11 **for each** *f* ∈ *F*~u~ **do** *f*.hash ← SHA-256(canonical JSON of *f* without its hash)
| 12 store *F*~u~ in the derived store; *L*.append(extract, SHA-256(*F*~u~), extractor version)
| 13 **return** *F*~u~
|
| **Algorithm 2.** Findings, retrieval, citation-constrained narration, claim decomposition, validation, conformal gate and abstention, provenance-ledger write.
| **Input:** *F*~u~; encoders *M*; ATT&CK v20.1 index; language model *P* with pinned SHA-256; threshold τ̂; novelty calibration scores; ledger *L*. **Output:** report *R*~u~.
| 14 *Y*~u~ ← *M*(*F*~u~): detection, category or family, ATT&CK technique and timeline, each with calibrated probability *p* and supporting fact identifiers
| 15 novel ← (conformal *p*-value of the 10-nearest-neighbour distance of *u* ≤ 0.01)
| 16 *D* ← descriptions of the techniques named in *Y*~u~, then BM25 (*k*~1~ = 1.2, *b* = 0.75) matches to the fact text, three in all, each cut at a full stop within 300 characters
| 17 prompt ← rules T1 + T2(*F*~u~, *Y*~u~, *D*); evidence strings NFKC-normalised, cut to 160 characters, escaped, wrapped in ⟨ev n = nonce⟩
| 18 *N* ← *P*(prompt) under grammar T3 over the identifiers in *F*~u~ and *Y*~u~; greedy decoding; at most 300 new tokens; seed 20261208
| 19 *L*.append(narrate, kind = generated, SHA-256 of model, prompt, grammar and *N*, seed, decoding settings)
| 20 **for each** sentence *c* of *N* **do** ▷ one claim; observed if it cites no finding, otherwise inferred
| 21     checks ← V1 citation and hash, V2 value and entity, V4 ATT&CK v20.1 consistency, V5 timeline order
| 22     **if** any check fails **then** *c* ← unsupported: remove from the narrative and flag
| 23     **else** *s*(*c*) ← 1 − *p*~ent~(*c*)·Π(*c*) ▷ *p*~ent~ from V3; Π = 1 if observed, else minimum *p* of the cited findings
| 24         **if** *c* is inferred **and** novel **then** *c* ← withheld
| 25         **else if** *s*(*c*) ≤ τ̂ **then** *c* ← validated **else** *c* ← withheld
| 26 *R*~u~ ← observed-evidence section (facts, digests, gap and tamper facts) + generated narrative of validated claims with marks + withheld and unsupported claims for analyst referral
| 27 *L*.append(validate, SHA-256 of claims, τ̂, α); *L*.append(report, SHA-256(*R*~u~)); close batch: Merkle root and Ed25519 signature with a local key over (start, end, root, head, time); keep the anchor (batch count, root) with *R*~u~
| 28 **return** *R*~u~
| ▷ Calibration, once per period on calibration narratives *i* = 1, …, *n* labelled by the reference labeller:
| 29 *r*~i~ ← min{*s*(*c*): *c* unsupported and passing V1, V2, V4 and V5 in narrative *i*}, or +∞ if there is none
| 30 *k* ← ⌊α(*n* + 1)⌋; τ̂ ← *k*-th smallest *r*~i~ (ties broken by seeded jitter); τ̂ ← −∞ if *k* < 1, which withholds every claim

Algorithm 1 is linear in the evidence. Hashing costs O(*B*) for *B* acquired bytes; minimisation, pseudonymisation and windowing cost O(*N*~e~) for *N*~e~ events; fact extraction costs O(*D* log *Q*~n~) for *D* features with binary search in benign tables of *Q*~n~ values, plus O(*D* log *D*) to rank candidates; space is O(*B* + *N*~e~ + *D*·*Q*~n~). Encoder training costs O(*E*·*N*·*d*·*h*) for *E* epochs, *N* training units, input dimension *d* and hidden width *h*. Narration costs O((*T*~p~ + *T*)·*P*) operations for *T*~p~ ≤ 1,500 prompt tokens, *T* ≤ 300 generated tokens and *P* parameters, plus attention terms that are small at this length; on a central processing unit the *T* sequential decoding steps dominate wall-clock time. Validation costs O(*C*·*V*) for *C* ≤ 12 claims and per-claim validator cost *V*, dominated by one entailment-model call; calibration sorts *n* values in O(*n* log *n*). Each ledger append is O(1), a batch root O(*b*) for *b* entries, an inclusion proof O(log *b*) and the verification walk O(*n*~L~) for *n*~L~ entries.
