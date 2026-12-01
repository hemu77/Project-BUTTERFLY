# Bedrock model access check (transcribed tool output)

Run by the operator's assistant through the AWS API as `AdministratorAccess/operator` on 2026-11-25,
`bedrock:GetFoundationModelAvailability`, region us-east-1. Values copied from the API responses.

| Model ID | agreementAvailability | authorizationStatus | entitlementAvailability |
|---|---|---|---|
| anthropic.claude-haiku-5-5 | NOT_AVAILABLE | AUTHORIZED | AVAILABLE |
| anthropic.claude-sonnet-5-5 | NOT_AVAILABLE | AUTHORIZED | AVAILABLE |
| anthropic.claude-sonnet-4-5-20250929-v1:0 | NOT_AVAILABLE | AUTHORIZED | AVAILABLE |
| anthropic.claude-haiku-4-5-20251001-v1:0 | NOT_AVAILABLE | AUTHORIZED | AVAILABLE |
| anthropic.claude-3-haiku-20240307-v1:0 | NOT_AVAILABLE | AUTHORIZED | AVAILABLE |
| cohere.command-r-v1:0 | NOT_AVAILABLE | AUTHORIZED | AVAILABLE |
| meta.llama3-1-8b-instruct-v1:0 | AVAILABLE | AUTHORIZED | AVAILABLE |
| mistral.mistral-small-2402-v1:0 | AVAILABLE | AUTHORIZED | AVAILABLE |
| amazon.nova-pro-v1:0 | AVAILABLE | AUTHORIZED | AVAILABLE |
| openai.gpt-oss-20b-1:0 | AVAILABLE | AUTHORIZED | AVAILABLE |
| deepseek.r1-v1:0 | AVAILABLE | AUTHORIZED | AVAILABLE |

Other calls the same day: `bedrock:GetUseCaseForModelAccess` returned stored form data (use-case
form on file); `organizations:DescribeOrganization` showed this account is the management account;
`marketplace-catalog:ListEntities` (Experience) returned 0 Private Marketplace experiences;
`account:GetContactInformation` country code US.

Converse from CloudShell (root, 2026-11-24 and 2026-11-25) returned:
`AccessDeniedException ... anthropic.claude-haiku-5-5 is not available for this account`.

Re-checked from CloudShell (`aws bedrock get-foundation-model-availability`) at 2026-11-25
22:24 and 2026-11-26 00:58, 02:30, 04:03 and 05:36 UTC: NOT_AVAILABLE each time.

An AWS Support case (Account and billing) was opened on 2026-11-25. The case number is not
recorded here.
