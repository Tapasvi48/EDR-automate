# Enterprise EASM benchmark and product priorities

This compares publicly documented features, not a penetration test, vendor ranking, or claim of feature parity. The methodology in this release starts with approved inventory and uses recorded observations. Scope, evidence, ownership, and expected access are separate.

| Reference | Documented product pattern | Aether product decision |
| --- | --- | --- |
| [Microsoft Defender EASM inventory filters](https://learn.microsoft.com/en-us/azure/external-attack-surface-management/inventory-filters), [dashboards](https://learn.microsoft.com/en-us/azure/external-attack-surface-management/understanding-dashboards) | Approved-inventory default; alternate inventory states for review; dashboards for actionable observation groups. | Keep candidate or ambiguous evidence separate from confirmed observations. Every actionable count should match the opened records. |
| [Rapid7 Surface Command Workspace and Queries](https://docs.rapid7.com/surface-command/workspace-queries/) | A visual query builder and saved definitions make asset review repeatable. | Make a review filter easy to reopen. Do not put user-entered asset or owner search terms into URLs. |
| [Palo Alto Cortex Xpanse use cases](https://docs-cortex.paloaltonetworks.com/r/Cortex-XPANSE/2/Cortex-Xpanse-Expander-User-Guide/Cortex-Xpanse-use-cases?contentId=92qrkRFjGVLBUJlOD33kXg) | Prioritizes critical exposures and policy issues for remediation. | Present the accountable owner and next action. Keep an approval gap or an evidence gap distinct from a confirmed policy issue. |

At the product level, EASM tools combine outside-in observations and inventory relationships, then apply ownership review and remediation workflows. Public product guidance does not establish each vendor’s internal toolchain or equivalence to a particular scanner. This release does not change active acquisition, discovery, or scanner configuration.

## Telecom handoff

Telecom has three overlapping operator queues: verify evidence, assign an owner, and confirm scope approval. A handoff can cover an individual observation or all matching observations up to an explicit limit. It is a local plain-text draft, never an automatic message, ticket, or scan. The filtered URL carries fixed queue, scope, and role filters but not free-text search. No service hint is treated as operator attestation.

Sources for the in-product review guide: [3GPP TS 33.501](https://www.etsi.org/deliver/etsi_ts/133500_133599/133501/16.08.00_60/ts_133501v160800p.pdf#page=36) and [GSMA FS.40](https://www.gsma.com/solutions-and-impact/technologies/security/wp-content/uploads/2024/07/FS.40-v3.0.pdf). They inform owner questions, not inferred service identity or a compliance verdict.

A logical next milestone is owner-attested interface and access expectations with an explicit review date, keyed to stable inventory identity and never inferred from ports, banners or shared addresses. A later comparison should surface a review discrepancy, not automatically declare public exposure or noncompliance.
