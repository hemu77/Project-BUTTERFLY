# Old and new commit IDs

On 2026-12-22 the history of this repository was rewritten once, to remove private values (AWS account
IDs, the Organization ID, a support case number, an e-mail address and the first versions of nine
screenshots) from old commits. The files on `main` did not change, and neither did any result. Every
commit ID did change.

The result files are evidence and are never edited by hand, so they still quote the IDs from the day
they were written. This table gives the matching commit today. The version that was judged in the
hackathon was `ae52dfd` and is now `458d794`.

| Quoted in the files | Commit today | Subject |
|---|---|---|
| `475d2d4f33` | `d27b25136a` | Merge PR #6: live run results and fixes (squash of PR #5) |
| `4e6c2831cc` | `c924f750a4` | Re-export the dogfood log (head 46) and init Terraform before the outside teardown |
| `8026b5581a` | `c81ebc1312` | Merge branch 'attacks/process' into integrate/attacks |
| `d18a2e6752` | `a54cc6b24d` | Drop temperature from Bedrock calls (Haiku 5.5 rejects it, found by the live smoke test);  |
| `f3f0cc563b` | `d2fe9a37ae` | Accept Haiku 5.5 reasoning blocks (discarded unread); 1,500 output tokens; attack cap $0.2 |
| `bc290be212` | `14abeae652` | Review: FAILURES row for the reasoning-block reply; per-case cost figures at 1,500 output  |
| `8e934c6a28` | `6236e40a16` | Spike B: create the two deliberate test policies with IGNORE_ALL_FINDINGS |
| `d6fe6575fe` | `a72203a862` | Spike B2: pin typing-extensions so a 3.13-built package imports on the 3.12 Lambda (live r |
| `7de5ca7818` | `7230ba97ac` | Eval role: allow only us-east-1/us-east-2/us-west-2 destinations for us. profiles called f |
| `1b89e16d13` | `0b0d418605` | Merge pull request #21 from hemu77/feat/access-analyzer-check |
| `ae52dfdb3c` | `458d7941ad` | Merge pull request #28 from hemu77/docs/final-upscale |
| `5e1e3ddb27` | `93feb03f52` | Make the STS session name valid for any change label |
| `3817d06037` | `416b2f649d` | FAILURES: live DynamoDB dependents finding and the CloudShell state-loss mistake |
| `27f5e54cfe` | `f2100c7d01` | Log Spike A's bulk delete as a change; anchor DOGFOOD.md file checks |
| `b26b0b8daf` | `87c1c6bfaf` | Merge PR #4: offline review fixes (Astra AGREE, Fable 5.2 AGREE x2) |
| `174889865f` | `bc20851a5a` | Make the locked dogfood log real and runnable |
| `be4796f9ff` | `120fb2e149` | Refuse changes to Butterfly's own resources before any key (fixes attack A20) |
| `01824b7dd7` | `d7e058d47a` | Align the direct-probe pass rule with the evidence it requires |
| `3d8b74a70e` | `fbb9432ee3` | Fix dogfood review: 35-day lock, applied entries, verifiable export, safer runs |
| `21f0a336ae` | `d20d95537a` | Use IAM action names, not API operation names, in IAM policies |
| `9425ea4667` | `849274a70a` | Checklist: record the Lambda update decision and the built Access Analyzer validator |
| `a0f8716080` | `adadbbd5da` | Corpus review fixes: favourable estate stated, real dependent and floors, tighter causes,  |
| `a60c29f036` | `b093b0f8e1` | Merge merge/spike-b-fixes into wp/corpus; Lambda updates now NEEDS-TWO in the corpus |
| `32cb0267ff` | `0a0e3342ad` | Treat the state bucket as Butterfly's own; one source for butterfly_arns |
