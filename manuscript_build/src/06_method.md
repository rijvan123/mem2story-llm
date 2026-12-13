## Methodology

Supplementary Table S3 lists the notation and Supplementary Equations S1–S16 the derivations.

**Integrity and pseudonymisation.** Every acquired item $a$ receives a digest, and every action appends a ledger entry $e_i$ linked to its predecessor:

$$d(a)=H(a),\qquad h_i=H\big(\mathrm{canon}(e_i)\,\|\,h_{i-1}\big),\qquad h_0=0^{256}$$

EQNUM(1)

where $H$ is SHA-256, $\mathrm{canon}$ gives canonical JSON and $\|$ concatenates. Each report closes a batch of $n_b$ entries with a Merkle root and an Ed25519 signature (local key $\mathrm{sk}$):

$$\Lambda_B=\mathrm{MTH}\big(h_{i_s},\ldots,h_{i_e}\big),\qquad \mathrm{sig}_B=\mathrm{Sign}_{\mathrm{sk}}\big(i_s,i_e,\Lambda_B,h_{i_e},t_B\big)$$

EQNUM(2)

where $\mathrm{MTH}$ is the RFC 6962 tree hash over entries $i_s$ to $i_e$ and $t_B$ is the UTC time. Any change to a signed entry alters $h_i$, $\Lambda_B$ or $\mathrm{sig}_B$ unless the adversary finds a collision or forges a signature:

$$P(\text{undetected tampering})\le\frac{q_H(q_H-1)}{2^{257}}+\varepsilon_{\mathrm{sig}}$$

EQNUM(3)

for $q_H$ hash evaluations and forgery advantage $\varepsilon_{\mathrm{sig}}$. The bound covers signed entries only, so a strict verifier keeps an anchor of the last signed batch (count and root) with the reports, refuses unsigned tail entries and any acquired item whose digest equals that of a generated narrative, and compares each shipped report with its ledgered digest. User, host and IP values $x$ of kind $\omega$ become keyed 64-bit tags [C113]:

$$\mathrm{ps}(x)=\mathrm{trunc}_{64}\,\mathrm{HMAC}_K\big(\omega\,\|\,\mathrm{nfkc}(x)\big),\qquad P(\text{collision})\le\frac{n_p(n_p-1)}{2^{65}}$$

EQNUM(4)

with key $K$ stored apart from the evidence, $\mathrm{nfkc}$ normalising and lower-casing, and $n_p$ distinct values.

**Evidence facts and anti-forensic masks.** For feature $j$ with value $v_j$ and benign training values $Q_j$,

$$\begin{gathered}q_j=\frac{|\{b\in Q_j:b<v_j\}|+\tfrac12|\{b\in Q_j:b=v_j\}|}{|Q_j|}\\ F_u=\mathrm{top}_{K_{\max}-|\Phi_u|}\big\{j:q_j<0.05\ \lor\ q_j>0.95\ \lor\ j\in\mathcal R\big\}\cup\Phi_u\end{gathered}$$

EQNUM(5)

ranked by $|q_j-\tfrac12|$, with always-report list $\mathcal R$, gap and tamper facts $\Phi_u$ of incident $u$ and $K_{\max}=40$. Each evidence fact $f_k=(\mathrm{mod}_k,\mathrm{art}_k,v_k,q_k,w_k,\eta_k)$ records modality, artefact, value, quantile, window and hash $\eta_k=H(\mathrm{canon}(f_k\setminus\eta_k))$. Technique $a$ acts on features $x\in\mathbb R^D$ through mask $m\in\{0,1\}^D$, missing completely at random (MCAR) or at random (MAR):

$$\begin{gathered}\tilde x=m\odot x+(1-m)\odot\tau_a(x)\\ \text{MCAR: }P(m\mid x,y)=P(m),\qquad \text{MAR: }P(m\mid x,y)=P(m\mid x_{\mathrm{obs}})\end{gathered}$$

EQNUM(6)

where $\tau_a$ removes, zeroes or alters the affected group, $y$ is the label and $x_{\mathrm{obs}}$ the unmasked part; otherwise data are missing not at random (MNAR). Equal mask rates for benign and malicious records make $m$ independent of $y$.

**Findings and retrieval.** Each encoder minimises, over $N$ masked training units,

$$\begin{aligned}\mathcal L(\theta)=-\frac1N\sum_{i=1}^{N}\Big[&\log p_\theta(y^{\mathrm d}_i\mid\tilde x_i)+\lambda_1y^{\mathrm d}_i\log p_\theta(y^{\mathrm f}_i\mid\tilde x_i)\\ &+\lambda_2\sum_{a}\big(y^{\mathrm t}_{ia}\log\sigma(z_{ia})+(1-y^{\mathrm t}_{ia})\log(1-\sigma(z_{ia}))\big)\Big]\\ &+\lambda_3\|\theta\|_2^2\end{aligned}$$

EQNUM(7)

with parameters $\theta$, detection, family and technique labels $y^{\mathrm d}$, $y^{\mathrm f}$, $y^{\mathrm t}$, technique logits $z$, logistic $\sigma$ and weights $\lambda_1$–$\lambda_3$. Temperature $T$, fitted on held-out training-period data, calibrates probabilities, and expected calibration error uses 15 equal-width bins $\mathcal S_\ell$ of $n_e$ units:

$$\begin{gathered}\hat p_T(y\mid x)=\frac{\exp(z_y/T)}{\sum_{y'}\exp(z_{y'}/T)}\\ \mathrm{ECE}=\sum_{\ell=1}^{15}\frac{|\mathcal S_\ell|}{n_e}\big|\mathrm{acc}(\mathcal S_\ell)-\mathrm{conf}(\mathcal S_\ell)\big|\end{gathered}$$

EQNUM(8)

where acc and conf give a bin's accuracy and mean confidence. Retrieval adds three ATT&CK v20.1 descriptions:

$$\begin{gathered}\mathrm{BM25}(Q,d)=\sum_{w\in Q}\ln\Big(1+\frac{N_d-n_w+0.5}{n_w+0.5}\Big)\frac{\mathrm{tf}(w,d)\,(k_1+1)}{\mathrm{tf}(w,d)+k_1\big(1-b+b\,|d|/\bar d\big)}\\ D_u=L(Y_u)\cup\mathrm{top}_{3-|L(Y_u)|}\,\mathrm{BM25}(Q_u,\cdot)\end{gathered}$$

EQNUM(9)

over $N_d=706$ descriptions $d$ (mean length $\bar d$; $n_w$ contain word $w$; term frequency $\mathrm{tf}$), with $k_1=1.2$, $b=0.75$, fact text $Q_u$ and look-up $L(Y_u)$ of techniques named in findings $Y_u$.

**Narration.** The language model with parameters $\psi$ writes narrative $N=(w_1,\ldots,w_{T_g})$, $T_g\le300$, greedily under citation grammar $\mathcal G$ [C065]:

$$\begin{gathered}p_\psi(N\mid F_u,Y_u,D_u)=\prod_{t=1}^{T_g}p_\psi(w_t\mid w_{<t},F_u,Y_u,D_u)\\ w_t=\arg\max_{w\in\Omega_t}p_\psi(w\mid w_{<t},F_u,Y_u,D_u)\end{gathered}$$

EQNUM(10)

where $\Omega_t$ holds tokens that keep $(w_{<t},w)$ a prefix of a string of $\mathcal G$, so every sentence ends with listed identifiers. The adapted baseline uses low-rank adaptation (LoRA) of each query, key, value and output projection:

$$W=W_0+\frac{\alpha_L}{r_L}\mathbf B\mathbf A,\qquad \mathbf B\in\mathbb R^{d_{\mathrm{out}}\times r_L},\quad \mathbf A\in\mathbb R^{r_L\times d_{\mathrm{in}}}$$

EQNUM(11)

with frozen $W_0$, input and output dimensions $d_{\mathrm{in}}$ and $d_{\mathrm{out}}$, $r_L=8$ and $\alpha_L=16$.

**Claim validation and conformal acceptance.** Sentence splitting gives the claims

$$\begin{gathered}\mathcal C_u=\{c_1,\ldots,c_{m_u}\},\qquad c=\big(\mathrm{text},F(c),Y(c)\big)\\ \mathrm{type}(c)=\begin{cases}\text{observed}, & Y(c)=\emptyset\\ \text{inferred}, & \text{otherwise}\end{cases}\end{gathered}$$

EQNUM(12)

with $m_u\le12$, cited facts $F(c)\subseteq F_u$ and findings $Y(c)\subseteq Y_u$. Validators $V_1,V_2,V_4,V_5\in\{0,1\}$ check citations and hashes, values and entities, ATT&CK consistency and timeline order; $V_3$ gives the probability $p_{\mathrm{ent}}(c)$ that the cited text entails the claim [C069]. They combine into a score and a top-down decision:

$$s(c)=1-p_{\mathrm{ent}}(c)\,\Pi(c),\qquad \Pi(c)=\begin{cases}1, & \text{observed}\\ \min_{y\in Y(c)}p_y, & \text{inferred}\end{cases}$$

EQNUM(13)

$$\begin{gathered}\delta(c)=\begin{cases}\text{unsupported}, & V_1V_2V_4V_5(c)=0\\ \text{withheld}, & \mathrm{type}(c)=\text{inferred and }\nu_u\le\alpha_{\mathrm{nov}}\\ \text{validated}, & s(c)\le\hat\tau\\ \text{withheld}, & \text{otherwise}\end{cases}\\ \nu_u=\frac{1+|\{i:d_i\ge d_u\}|}{n_0+1}\end{gathered}$$

EQNUM(14)

where $p_y$ is the calibrated probability of finding $y$, and $\nu_u$ is the conformal p-value of the mean distance $d_u$ from $u$ ($d_i$ for calibration incident $i$) to its 10 nearest of $n_0$ calibration incidents, with $\alpha_{\mathrm{nov}}=0.01$ [C079]. From $n$ calibration narratives with reference labels $\mathrm{lab}(c)$,

$$\begin{gathered}r_i=\min\big\{s(c):c\in\mathcal C_i,\ V_1V_2V_4V_5(c)=1,\ \mathrm{lab}(c)=\text{unsupported}\big\}\\ \hat\tau=r_{(k)},\qquad k=\lfloor\alpha(n+1)\rfloor\\ P(U_{n+1}\ge1)\le\frac{k}{n+1}\le\alpha\end{gathered}$$

EQNUM(15)

where $r_i=+\infty$ for an empty set, $r_{(k)}$ is the $k$-th smallest value, $U_{n+1}$ counts unsupported claims among a new narrative's validated claims $\mathcal V_{n+1}$, and $\alpha=0.05$ [C067, C079]. It needs $n\ge19$ exchangeable narratives and bounds the false-discovery rate $\mathbb E[U/\max(1,|\mathcal V|)]$. Under drift it loosens by the shift in the distribution of $r$ [C081]:

$$\begin{gathered}P_Q(U_{n+1}\ge1)\le\frac{k}{n+1}+\Delta_+\\ \Delta_+=\sup_x\big[F_Q(x)-F_P(x)\big]\le d_{\mathrm{TV}}(P,Q)\end{gathered}$$

EQNUM(16)

where $F_P$ and $F_Q$ are distribution functions of $r$ in calibration period $P$ and test period $Q$, and $d_{\mathrm{TV}}$ is total variation distance; we therefore report realised rates per period.

**Narration metrics and the grounding limit.** For assessed claims $\mathcal A$, true claims $\mathcal A^+$ (reference labels), ground-truth facts $G_u$, the facts $M(\cdot)$ claims state and entailment $\vDash$, factual precision (FactP), completeness (Comp), citation precision (CitP) and recall (CitR), and unsupported-claim (UR) and contradiction (CR) rates are

$$\begin{gathered}\mathrm{FactP}=\frac{|\mathcal A^+|}{|\mathcal A|},\qquad \mathrm{Comp}=\frac{|G_u\cap M(\mathcal A^+)|}{|G_u|}\\ \mathrm{CitP}=\frac{\sum_c|\{f\in F(c):\mathrm{rel}(f,c)\}|}{\sum_c|F(c)|},\qquad \mathrm{CitR}=\frac{|\{c:F(c)\cup Y(c)\vDash c\}|}{|\mathcal A|}\\ \mathrm{UR}=\frac{|\{c:F_u\cup Y_u\nvDash c\}|}{|\mathcal A|},\qquad \mathrm{CR}=\frac{|\{c:F_u\cup Y_u\vDash\neg c\}|}{|\mathcal A|}\end{gathered}$$

EQNUM(17)

where $\mathrm{rel}(f,c)$ holds if $f$ entails $c$ or is needed for $F(c)\cup Y(c)$ to entail it [C062, C063, C066]. UR uses all facts of the incident, so uncited baselines can be scored. Let $\Gamma_u$ be the statements entailed by $F_u\cup Y_u$, with evidence coverage $\kappa_u=|G_u\cap\Gamma_u|/|G_u|$. A validated claim stating a ground-truth fact outside $\Gamma_u$ is unsupported, so

$$\begin{gathered}\mathrm{Comp}_u\le\min\Big\{\kappa_u+\mathbb 1[U_u\ge1],\ \frac{m_{\max}g_{\max}}{|G_u|}\Big\}\\ \mathbb E[\mathrm{Comp}]\le\mathbb E[\kappa_u]+\alpha\\ \mathbb E[\tilde\kappa_u]=\frac1{|G_u|}\sum_{g\in G_u\cap\Gamma_u}\big(1-\rho^{s_g}\big)\end{gathered}$$

EQNUM(18)

where $m_{\max}=12$, $g_{\max}$ is the most ground-truth facts one claim states, and $\tilde\kappa_u$ is the coverage after MCAR masking at rate $\rho$ when $s_g$ independent artefacts support fact $g$. Hence a narrative cannot state what a cleared channel contained unless another modality supports it.

**Detection, calibration and privacy metrics.** At prevalence $\pi$, a detector with true- and false-positive rates TPR and FPR has positive predictive value PPV [C032]

$$\begin{gathered}\mathrm{PPV}=\frac{\mathrm{TPR}\,\pi}{\mathrm{TPR}\,\pi+\mathrm{FPR}\,(1-\pi)}\\ \mathrm{PPV}\ge\mathrm{PPV}^*\iff\mathrm{FPR}\le\frac{\mathrm{TPR}\,\pi\,(1-\mathrm{PPV}^*)}{\mathrm{PPV}^*(1-\pi)}\end{gathered}$$

EQNUM(19)

for target $\mathrm{PPV}^*$. From true and false positives and negatives (TP, FP, TN, FN), with Matthews correlation coefficient MCC,

$$\begin{gathered}\mathrm{TPR}=\frac{TP}{TP+FN},\qquad \mathrm{FPR}=\frac{FP}{FP+TN},\qquad F_1=\frac{2TP}{2TP+FP+FN}\\ \mathrm{MCC}=\frac{TP\cdot TN-FP\cdot FN}{\sqrt{(TP+FP)(TP+FN)(TN+FP)(TN+FN)}}\end{gathered}$$

EQNUM(20)

We summarise a metric's values $f_1,\ldots,f_{N_p}$ over $N_p$ test periods by the area under time,

$$\mathrm{AUT}=\frac1{N_p-1}\sum_{j=1}^{N_p-1}\frac{f_j+f_{j+1}}2$$

EQNUM(21)

membership inference against the adapted model by its advantage, with balanced accuracy BA [C112],

$$\mathrm{Adv}=\mathrm{TPR}_{\mathrm{MI}}-\mathrm{FPR}_{\mathrm{MI}}=2\,\mathrm{BA}_{\mathrm{MI}}-1$$

EQNUM(22)

and a classifier $\phi(m)$ that sees only the masks by its area under the receiver operating characteristic curve,

$$\begin{gathered}\mathrm{AUC}_m=P\big(\phi(m^+)>\phi(m^-)\big)+\tfrac12P\big(\phi(m^+)=\phi(m^-)\big)\\ \mathrm{AUC}_m=\tfrac12\quad\text{if }m\perp y\end{gathered}$$

EQNUM(23)

for masks $m^+$ and $m^-$ of malicious and benign records; a confidence interval excluding ½ reveals leakage.

**Cost.** A report's ledger batch costs

$$C_L=(3n_b-1)\,c_H+c_{\mathrm{sig}},\qquad |\mathrm{proof}|=\lceil\log_2n_b\rceil$$

EQNUM(24)

for hash cost $c_H$ ($n_b$ chain and $2n_b-1$ tree hashes), signing cost $c_{\mathrm{sig}}$ and inclusion-proof length $|\mathrm{proof}|$. CPU decoding is memory-bound:

$$t_{\mathrm{gen}}\approx\frac{T_p}{v_{\mathrm{pf}}}+\frac{T_g\,P_a\,b_w}{B_{\mathrm{mem}}},\qquad \mathrm{FLOP}\approx2P_a(T_p+T_g)$$

EQNUM(25)

with floating-point operations FLOP, $T_p\le1{,}500$ prompt tokens, prefill rate $v_{\mathrm{pf}}$, $P_a$ active parameters, $b_w$ bytes per weight and memory bandwidth $B_{\mathrm{mem}}$.

**Ethics and dual use.** We use only research feature tables, telemetry logs and metadata; no malware is downloaded, unpacked or executed. Identifiers are pseudonymised and derived data erased after retention. Generated narratives support a qualified examiner, are labelled as generated and are never presented as evidence. The released code contains no binaries, evasion recipes or generators of unlabelled synthetic evidence. No human participants are involved.
