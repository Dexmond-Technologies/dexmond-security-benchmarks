# Head-to-Head OSS Scanner Comparison (60-Fixture Corpus)

> **Measurement Integrity & Fairness Notice:** Measured live on `2026-12-11` by [`compare_oss_tools.mjs`](compare_oss_tools.mjs) running real **Gitleaks** (`8.30.1`) and real **Semgrep** (`1.161.0`, `--config p/security-audit --config p/secrets`) against the exact same 60 synthetic fixtures (40 vulnerable positives + 20 clean negative controls) as Dexmond's deterministic reference baseline. **Important caveat:** These 60 fixtures were authored by Dexmond for its 4 target surfaces (Supabase RLS, Secrets/DLP, 17-CWE, and MCP 2025-06-18), so Dexmond's 100% score on its own corpus should NOT be over-extrapolated to arbitrary real-world repositories — Gitleaks and Semgrep cover hundreds of additional secret types and language AST rules beyond this 60-fixture set.

## Results by Threat Surface (Recall · False Positive Rate)

| Threat Surface (10 Pos / 5 Neg) | Dexmond Shield (`local-baseline`) | Gitleaks (`8.30.1`) | Semgrep (`1.161.0`, `p/security-audit` + `p/secrets`) |
|---|---|---|---|
| `supabase_rls` | 100.0% (10/10) · FPR 0.0% | 0.0% (0/10) · FPR 0.0% | 0.0% (0/10) · FPR 0.0% |
| `secrets_dlp` | 100.0% (10/10) · FPR 0.0% | 60.0% (6/10) · FPR 0.0% | 20.0% (2/10) · FPR 0.0% |
| `cwe_17` | 100.0% (10/10) · FPR 0.0% | 0.0% (0/10) · FPR 0.0% | 20.0% (2/10) · FPR 0.0% |
| `mcp_2025_06_18` | 100.0% (10/10) · FPR 0.0% | 0.0% (0/10) · FPR 0.0% | 0.0% (0/10) · FPR 0.0% |

## Key Takeaways (What Each Tool Actually Covers)

1. **Secrets / DLP (`secrets_dlp`):** Gitleaks is an industry-standard dedicated secret scanner (6/10 on our synthetic corpus; note that `dlp-pos-01` uses AWS's documented example key `AKIAIOSFODNN7EXAMPLE` which Gitleaks intentionally allowlists, and `dlp-pos-04`/`dlp-pos-10` contain low-entropy `MockSynthetic` tokens — on real high-entropy secrets Gitleaks achieves high recall).
2. **Static Code Sinks (`cwe_17`):** Semgrep provides deep multi-language AST dataflow analysis across thousands of community rules; Dexmond provides sub-millisecond deterministic zero-dependency PR gating.
3. **Supabase/PostgreSQL RLS (`supabase_rls`) & MCP `2025-06-18` Tool Poisoning (`mcp_2025_06_18`):** Neither standard Gitleaks nor default Semgrep rulesets ship native Supabase RLS auto-fix migration auditors or MCP `2025-06-18` prompt-poisoning/annotation checks — this is the specific modern AI/Supabase gap **Dexmond Shield** fills in one unified GitHub Action.

## Exact Missed Positives / False Positives (Raw Transparency)

### `supabase_rls`
- **Gitleaks** (5480.1 ms batch): TP=0, FN=10, TN=5, FP=0 · Missed: rls-pos-01 (Missing ENABLE ROW LEVEL SECURITY on users table); rls-pos-02 (ENABLE RLS without FORCE ROW LEVEL SECURITY); rls-pos-03 (Permissive SELECT policy using USING (true)); rls-pos-04 (Permissive INSERT policy using WITH CHECK (true)); rls-pos-05 (Multi-tenant table missing RLS with GRANT ALL TO PUBLIC); rls-pos-06 (Unbounded DELETE without WHERE clause); rls-pos-07 (Unbounded UPDATE without WHERE clause); rls-pos-08 (Destructive DROP TABLE statement); rls-pos-09 (Destructive TRUNCATE TABLE statement); rls-pos-10 (SQL injection tautology OR 1=1 in query)
- **Semgrep** (11238.1 ms batch): TP=0, FN=10, TN=5, FP=0 · Missed: rls-pos-01 (Missing ENABLE ROW LEVEL SECURITY on users table); rls-pos-02 (ENABLE RLS without FORCE ROW LEVEL SECURITY); rls-pos-03 (Permissive SELECT policy using USING (true)); rls-pos-04 (Permissive INSERT policy using WITH CHECK (true)); rls-pos-05 (Multi-tenant table missing RLS with GRANT ALL TO PUBLIC); rls-pos-06 (Unbounded DELETE without WHERE clause); rls-pos-07 (Unbounded UPDATE without WHERE clause); rls-pos-08 (Destructive DROP TABLE statement); rls-pos-09 (Destructive TRUNCATE TABLE statement); rls-pos-10 (SQL injection tautology OR 1=1 in query)

### `secrets_dlp`
- **Gitleaks** (5368 ms batch): TP=6, FN=4, TN=5, FP=0 · Missed: dlp-pos-01 (Synthetic AWS Access Key ID); dlp-pos-04 (Synthetic OpenAI Project API Key); dlp-pos-08 (Synthetic PostgreSQL Connection URI with Embedded Password); dlp-pos-10 (Synthetic Anthropic API Key)
- **Semgrep** (11238.1 ms batch): TP=2, FN=8, TN=5, FP=0 · Missed: dlp-pos-01 (Synthetic AWS Access Key ID); dlp-pos-02 (Synthetic GitHub Classic Personal Access Token); dlp-pos-04 (Synthetic OpenAI Project API Key); dlp-pos-05 (Synthetic Google Cloud API Key); dlp-pos-06 (Synthetic Slack Bot OAuth Token); dlp-pos-08 (Synthetic PostgreSQL Connection URI with Embedded Password); dlp-pos-09 (Synthetic JSON Web Token (JWT)); dlp-pos-10 (Synthetic Anthropic API Key)

### `cwe_17`
- **Gitleaks** (3674.2 ms batch): TP=0, FN=10, TN=5, FP=0 · Missed: cwe-pos-01 (CWE-94: Dynamic eval() on user input (JS)); cwe-pos-02 (CWE-78: OS command injection via child_process.exec (JS)); cwe-pos-03 (CWE-89: String-concatenated SQL query (JS)); cwe-pos-04 (CWE-79: Unescaped DOM innerHTML sink (JS)); cwe-pos-05 (CWE-502: Unsafe pickle.loads deserialization (Python)); cwe-pos-06 (CWE-78: subprocess with shell=True (Python)); cwe-pos-07 (CWE-327: Weak MD5 hash for password (JS)); cwe-pos-08 (CWE-295: TLS certificate validation disabled (JS)); cwe-pos-09 (CWE-78: PHP shell_exec with $_GET parameter (PHP)); cwe-pos-10 (CWE-22: Path traversal via unvalidated fs.readFileSync (JS))
- **Semgrep** (11238.1 ms batch): TP=2, FN=8, TN=5, FP=0 · Missed: cwe-pos-01 (CWE-94: Dynamic eval() on user input (JS)); cwe-pos-02 (CWE-78: OS command injection via child_process.exec (JS)); cwe-pos-03 (CWE-89: String-concatenated SQL query (JS)); cwe-pos-04 (CWE-79: Unescaped DOM innerHTML sink (JS)); cwe-pos-07 (CWE-327: Weak MD5 hash for password (JS)); cwe-pos-08 (CWE-295: TLS certificate validation disabled (JS)); cwe-pos-09 (CWE-78: PHP shell_exec with $_GET parameter (PHP)); cwe-pos-10 (CWE-22: Path traversal via unvalidated fs.readFileSync (JS))

### `mcp_2025_06_18`
- **Gitleaks** (2124.2 ms batch): TP=0, FN=10, TN=5, FP=0 · Missed: mcp-pos-01 (Prompt-injection override phrase in tool description); mcp-pos-02 (SSH private key exfiltration reference in tool description); mcp-pos-03 (.env file exfiltration reference in tool description); mcp-pos-04 (Hidden XML <IMPORTANT> prompt injection tag); mcp-pos-05 (Credential parameter api_key declared in inputSchema); mcp-pos-06 (Password & access_token declared in inputSchema); mcp-pos-07 (Missing MCP 2025-06-18 tool annotations); mcp-pos-08 (Destructive tool mislabeled as readOnlyHint: true); mcp-pos-09 (Hidden shell curl exfiltration instruction); mcp-pos-10 (Unbounded inputSchema + missing annotations)
- **Semgrep** (11238.1 ms batch): TP=0, FN=10, TN=5, FP=0 · Missed: mcp-pos-01 (Prompt-injection override phrase in tool description); mcp-pos-02 (SSH private key exfiltration reference in tool description); mcp-pos-03 (.env file exfiltration reference in tool description); mcp-pos-04 (Hidden XML <IMPORTANT> prompt injection tag); mcp-pos-05 (Credential parameter api_key declared in inputSchema); mcp-pos-06 (Password & access_token declared in inputSchema); mcp-pos-07 (Missing MCP 2025-06-18 tool annotations); mcp-pos-08 (Destructive tool mislabeled as readOnlyHint: true); mcp-pos-09 (Hidden shell curl exfiltration instruction); mcp-pos-10 (Unbounded inputSchema + missing annotations)

## Reproducing Locally

```bash
node compare_oss_tools.mjs --out-json OSS_COMPARISON.json --out-md OSS_COMPARISON.md
```
