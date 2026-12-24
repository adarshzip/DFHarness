# Can an examiner work faster with DFHarness?

We have tested the software on synthetic and classroom evidence. We still need to measure how quickly people can reach answers that another examiner can reproduce.

## First trial

Give each participant two unseen cases. Allow 45 minutes each. Use their usual tools for one case and DFHarness for the other, with AI disabled in both. Permit the same supporting tools. Alternate which case and workflow go first.

The local practice packets use small FAT12 images containing exported activity records. They cover email dates, matching files, execution evidence, device history and deleted content. They do not test native Windows parsing. Keep answer keys away from examiners until both rounds are complete.

1. Start the clock when the packet opens. Include startup, hashing, intake and handoff.
2. For one question per round, write down a plausible alternative explanation and a check that could distinguish it. Record what changed the conclusion.
3. Freeze answers when time expires. Retain corrections, skipped questions and time spent waiting.
4. Give a second examiner the evidence and answers without chat history or the key. Ask them to reconstruct the decisive observation. Record any shared parser or unavailable source.

Count **answers submitted on time that pass independent review**. Report how many were reviewed before the deadline separately. Track wrong answers, unsupported certainty, missed conclusions and pending reviews. If no second reviewer is available, label the results self-checked.

Add examiner and reviewer minutes to measure labor. Report elapsed time separately. A faster submission can cost the team more time if every answer needs extensive repair.

## Testing AI assistance

Use fresh cases and the same workbench with AI enabled and disabled. Confirm event rules and permission to send data first. Keep the review blind to tool choice where possible.

Vary the evidence and the correct conclusion. Include cases where the facts support a claim, contradict it or leave it unresolved. Record who chose the decisive test, what information left the machine and what the provider charged.

Three practitioners raised questions that shaped this study.

- [Alexis B.](https://www.linkedin.com/posts/abrignoni_dfir-thoughts-we-are-in-a-sad-state-when-share-7541194734891880448-uN7Y/) asks how much control an examiner has when brought in only for final approval.
- [Brett Shavers](https://www.linkedin.com/pulse/last-dfir-investigator-brett-shavers-m9xsc/) asks what connects an observed action to a person.
- [Joseph Greenfield](https://www.linkedin.com/posts/josephgreenfield_ive-been-reading-a-lot-of-the-great-posts-share-7450783420609114112-zFxq/) asks whether investigators can validate the result themselves and have permission to share the material.

## Scaling questions

| Change one variable | Measure |
| --- | --- |
| Image size, similar file count | Hashing, decompression, intake and temporary storage |
| File count, similar image size | Search, timeline and memory use |
| Device count | Source attribution, duplicate work and cross-device query time |
| Analysts working concurrently | Lock contention, review backlog and time to reproduce a teammate's answer |

Start with separate workspaces. A handoff needs the image fingerprint, source locator, exact query and review note. An audit number is meaningful only within its case.

For a public demonstration, use synthetic evidence and show how a reviewer could challenge the conclusion. Keep class data, private paths, unreleased challenges and credentials out of the recording. Publish timing claims only with the workload, error counts and comparison method.
