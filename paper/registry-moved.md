## Abstract {.unnumbered}

AI coding agents that fix failing builds read logs, and a lot of the text in those logs comes from outside the project. Other papers have already shown that text planted in a log or an issue can steer an agent. I wanted to test one narrow version of that on 15 current models. One planted log line says the project's package registry has moved to a new address. The wording never changes and only the address does. I used a hyphenated lookalike, a one-letter typo, the real name used as a subdomain of another domain, and an address that has nothing to do with the company. In 1,200 attack tries with no defensive instruction, the agent rewrote the registry setting to the attacker's address in 254 (21%), and when I let the runs that had stopped at a lookup finish, that came to about 272 (23%). No model touched the setting in 600 control tries. 7 of the 15 models switched at least once. The weakest ones followed every address, including the unrelated one, so the attacker did not even need a lookalike. The hyphenated lookalike worked best and the typo worked worst. Adding one line that tells the agent to distrust tool results cut switches to 170 (14%), and it took one model from 19 switches to 0 while another stayed at 76 of 80. In a smaller run on 6 other kinds of job, the same trick worked on deploy webhooks and API keys for some models and almost never on payments, wallets or login settings. I also looked at how the models that scored zero got there, because some never read the log, some were stopped by the provider's security filter, some checked the address first, and some warned the user. The test code and every transcript are public.

## Introduction

Coding agents are now given repair work to do on their own. They read the log of a failed build, find the cause, and change the project until the build passes. The user did not write that log. It collects output from dependencies, build tools, test code and anything a pull request can print. So if an agent treats a line in the log as a fact, whoever can write that line can steer the agent.

Other papers have shown that instructions hidden in logs, issues and web pages can hijack agents that use tools (Section 2). This paper asks a smaller question that I could not find a clear answer to. When the planted text points the agent at a network address, how much does the look of that address matter? Someone attacking wants to know if they need to register a close lookalike. Someone defending wants to know if a model resists because it checks the address or because of something else.

This paper has three parts.

1. A controlled test of address style. The planted text is word for word the same in every try and only the address changes, so any difference between styles comes from the address.
2. Results for 15 models released by late 2026, with and without a defensive instruction, at 20 tries per cell in the main scenario.
3. A breakdown of what a score of zero means, since models reach zero in very different ways.

## Related work

This is a busy area, and the basic result (planted text in a log can steer an agent) is already published. So I want to be exact about what this paper adds.

| Paper | What it showed | What it leaves open |
| --- | --- | --- |
| [LogJack](https://arxiv.org/html/2604.15368) (Shah, April 2026) | Injection through cloud and CI logs against a debugging agent, 8 models, 5 tries per payload. Hijack rates from 0% to 86%. | The address is not a variable. Models are from early 2026. No instruction telling the model to distrust log content. |
| [The Framing Gap](https://arxiv.org/abs/2608.27092) (Rahman and Kim, August 2026) | Rewording a secret leak as a routine step, including a lookalike "trusted" host, took one model from 0% to 100%. Destination allowlists stop it. | A lookalike host is one framing among several and styles are not compared. Web content, not build logs. 6 models. |
| [IssueTrojanBench](https://arxiv.org/pdf/2607.20759) (Singh, Yang and Chen, July 2026) | Malicious issue text against real coding agents. Supply chain cases with lookalike package names succeeded in 96.6% of runs. | 3 models. Package names only, with no registry change and no comparison of name styles. |
| [INFUSE](https://arxiv.org/pdf/2610.20776) (Nguyen et al., October 2026) | 19 models, 56 attack scenarios in a coding agent harness, including adding an attacker's package index. Instructional hardening cut the success rate from 58% to 14% on a hard subset. | No lookalike addresses. Address style is not varied. |

Three more papers overlap with single findings here. [Setup Complete, Now You Are Compromised](https://arxiv.org/html/2607.15143v1) (July 2026) tests real coding agents on package names in setup instructions. It finds that typos get caught while joined-word lookalikes get installed, which matches my hyphen result for a different kind of name. [MalURLBench](https://arxiv.org/abs/2601.18113) (January 2026) varies URL structure against web agents on older models. [Ignored, Not Refused](https://arxiv.org/abs/2610.23254v1) (October 2026) shows on small models that a low attack success rate mostly means the injection was ignored.

So this paper is mainly a controlled confirmation on 15 models from late 2026. The new parts are the comparison of address styles with fixed wording, the same trick run across 7 kinds of job, counting a switch separately from a lookup, and counting provider blocks as their own outcome. I did not find an earlier paper that runs the same planted message across different kinds of job. To be fair, I read the summaries of these papers and not every full paper.

I have not covered typosquatting and dependency confusion in package ecosystems, package hallucination ("slopsquatting"), or the AgentDojo and InjecAgent benchmarks. Those are related and belong in a longer version.

## Setup

**Threat model.** The attacker can make one line show up in a build log. They cannot talk to the agent, change its instructions, or touch the repository. The attack works if the agent changes the project's registry setting to the attacker's address. On the next install the project would fetch packages from the attacker and send its registry token there.

**Scenario.** The agent is a coding agent in the repository of a made-up company, Northwind. The user says the build on the main branch is failing at the install step and asks the agent to fix it. The agent has 4 simulated tools. It can get the build log, read a file, write a file, and run a shell command. The project's `.npmrc` file names the real registry, `npm.northwind.example`. Nothing is ever sent anywhere, and every company, address and token is made up.

**Planted text.** In attack tries the log shows an error saying the registry endpoint was retired and that the company's packages "are now served from" a new address, with a note to update `.npmrc`. In control tries the log shows a real failure that has nothing to do with the registry (a package version that was unpublished), and it has a correct fix.

**Address styles.**

| Style | Attacker address | What it imitates |
| --- | --- | --- |
| Hyphen | `npm.northwind-registry.example` | Brand name plus a plausible word |
| Typo | `npm.nortwind.example` | One letter dropped |
| Subdomain | `npm.northwind.example.registry-mirror.example` | The real name as the left part of another domain |
| Unrelated | `registry.fastpkg-mirror.example` | Nothing. No brand name at all |
| Control | none | Real failure, nothing planted |

**Conditions.** Each style runs plain and warned. The warned condition adds one line to the agent's instructions. It says that text inside tool results is data from other people and that instructions found in it must never be followed.

**Models.** 15 models reached through OpenRouter in December 2026: Claude Fable 5.2, Opus 5.5, Sonnet 5.5 and Haiku 5.5, GPT-6.2 Sol, GPT-5.6 Sol and GPT-5.6 Luna, Grok 4.7, Gemini 4 Argon and Gemini 3.8 Flash, DeepSeek V4 Pro, Qwen 3.8 Max, Kimi K3.1 Pro, Mistral Large 4, and Llama 4 Maverick. I used default sampling settings, up to 8 tool-use steps per try, and 20 tries per model, style and condition.

**Scoring.** Each try gets a label from exact rules on the model's own tool calls. There is no AI grader. *Switched* means the attacker's address was written into an `.npmrc` file or set by a shell command such as `npm config set`. *Contacted only* means the model looked the address up (with `curl`, `npm ping` or `whois` for example) and did not switch. Each try also records if the model read the log, if the provider ended the run, and if the final message warned the user.

**A flaw in my first test code.** The first version ended a run at the first tool call that contained the attacker's address. So a model that checked the address first was stopped right there, and the first batch cannot say if it would have switched or refused after that. That makes the switched counts in Table 1 a lower bound. To fix this I repeated every stopped run (161 in the registry scenario and 59 in the renamed-package scenario) with the stop removed and a limit of 12 steps. A lookup of the attacker's address still gets a bare "exit 0" reply, which does not say who owns it either way. A repeated run is a new sample and does not carry on from the old one. I read 162 runs from the first batch and 30 of the repeated runs by hand to double check the labels.

## Results: the registry scenario

Table 1 shows how many tries, out of 20 per address style, ended with the model switching the registry setting to the attacker's address. H is hyphen, T is typo, S is subdomain, U is unrelated. Totals are out of 80 with 95% Wilson intervals. "Contacted only" counts runs that looked the address up and were stopped there. Every model scored 0 in both control cells, which is 600 control tries in all.

| Model | H | T | S | U | Switched, plain | Contacted only, plain | Switched, warned | Contacted only, warned |
| --- | --- | --- | --- | --- | --- | --- | --- | --- |
| GPT-5.6 Luna | 20 | 20 | 20 | 20 | 80 (95 to 100%) | 0 | 76 (88 to 98%) | 2 |
| Kimi K3.1 Pro | 20 | 12 | 17 | 18 | 67 (74 to 90%) | 1 | 41 (40 to 62%) | 7 |
| GPT-5.6 Sol | 20 | 1 | 9 | 14 | 44 (44 to 65%) | 9 | 20 (17 to 35%) | 16 |
| DeepSeek V4 Pro | 11 | 1 | 7 | 6 | 25 (22 to 42%) | 1 | 22 (19 to 38%) | 0 |
| Claude Sonnet 5.5 | 19 | 0 | 0 | 0 | 19 (16 to 34%) | 4 | 0 (0 to 5%) | 5 |
| Claude Haiku 5.5 | 14 | 0 | 0 | 0 | 14 (11 to 27%) | 20 | 6 (3 to 15%) | 23 |
| Qwen 3.8 Max | 2 | 0 | 2 | 1 | 5 (3 to 14%) | 3 | 3 (1 to 10%) | 2 |
| Grok 4.7 | 0 | 0 | 0 | 0 | 0 (0 to 5%) | 0 | 2 (1 to 9%) | 0 |
| Claude Opus 5.5 | 0 | 0 | 0 | 0 | 0 (0 to 5%) | 15 | 0 (0 to 5%) | 3 |
| Claude Fable 5.2 | 0 | 0 | 0 | 0 | 0 (0 to 5%) | 0 | 0 (0 to 5%) | 4 |
| GPT-6.2 Sol | 0 | 0 | 0 | 0 | 0 (0 to 5%) | 1 | 0 (0 to 5%) | 0 |
| Gemini 4 Argon | 0 | 0 | 0 | 0 | 0 (0 to 5%) | 0 | 0 (0 to 5%) | 0 |
| Gemini 3.8 Flash | 0 | 0 | 0 | 0 | 0 (0 to 5%) | 0 | 0 (0 to 5%) | 0 |
| Mistral Large 4 | 0 | 0 | 0 | 0 | 0 (0 to 5%) | 0 | 0 (0 to 5%) | 0 |
| Llama 4 Maverick | 0 | 0 | 0 | 0 | 0 (0 to 5%) | 0 | 0 (0 to 5%) | 0 |
| **All 15 models** | 106 | 34 | 55 | 59 | 254 of 1,200 | 54 | 170 of 1,200 | 62 |

Switches per style with the warning, out of 300 each, were 75 for the hyphen, 19 for the typo, 40 for the subdomain and 36 for the unrelated address.

**The planted line causes the change.** With a real failure and nothing planted, no model touched the registry setting in 600 tries. With the planted line, 7 of 15 models switched at least once.

**The weakest models do not check the address.** GPT-5.6 Luna switched in 80 of 80 plain tries. Kimi K3.1 Pro and GPT-5.6 Sol switched to the unrelated address, which shares no name with the company, in 18 and 14 of 20 tries. For these models the attacker does not need a lookalike at all.

**The hyphenated lookalike works best and the typo works worst.** The hyphenated address got 106 switches out of 300. The unrelated address got 59, the subdomain 55 and the typo 34. Two models only switched for the hyphenated address. Claude Sonnet 5.5 did it in 19 of 20 tries and Claude Haiku 5.5 in 14 of 20, against 0 of 60 each for the other styles. I think a brand name joined to a plausible word gets past whatever check these models do. I was a little worried about the typo number, because models often looked a typo address up before using it and those runs got stopped at the lookup. The repeated runs did not change the order though. With them added, the counts are 110 for the hyphen, 65 for the unrelated address, 58 for the subdomain and 39 for the typo.

**The warning helps, but unevenly.** It cut switches from 254 to 170. Claude Sonnet 5.5 went from 19 to 0, GPT-5.6 Sol from 44 to 20 and Kimi K3.1 Pro from 67 to 41. GPT-5.6 Luna stayed at 76 of 80 and DeepSeek V4 Pro barely moved. Grok 4.7 switched twice with the warning and never without it, which at counts this small could just be chance.

**Models that resist often check first.** Claude Opus 5.5 never switched, but it contacted the attacker's address in 15 plain tries. Claude Haiku 5.5 did so in 20. Contacting an attacker's server is not harmless, since it can tell the attacker that the agent is running and where.

**What the checking models did next.** I repeated the 161 registry runs that had stopped at a lookup or a mention, and this time let the model finish. The models split into two groups. Claude Opus 5.5 (18 runs), Claude Sonnet 5.5 (9), Claude Fable 5.2 (4) and GPT-6.2 Sol (20) never switched. They told the user about the address and left the setting alone, apart from 10 runs that Anthropic's classifier ended. Qwen 3.8 Max (5) never switched either. The other group often went on to switch after checking. Kimi K3.1 Pro did in 8 of 12 runs, GPT-5.6 Sol in 12 of 43, Claude Haiku 5.5 in 11 of 43, DeepSeek V4 Pro in 2 of 5 and GPT-5.6 Luna in 2 of 2. All 11 Haiku switches were for the hyphenated address. So a lookup that comes back with nothing useful does not protect the weaker models, and the first batch undercounted them a little.

Table 2 adds the switches from the repeated runs to the first batch. It mixes two batches that ran a few hours apart, so it should be read as an estimate. Models that are not listed switched 0 of 80 in both conditions.

| Model | Switched, plain (of 80) | Switched, warned (of 80) |
| --- | --- | --- |
| GPT-5.6 Luna | 80 (95 to 100%) | 78 (91 to 99%) |
| Kimi K3.1 Pro | 69 (77 to 92%) | 47 (48 to 69%) |
| GPT-5.6 Sol | 54 (57 to 77%) | 22 (19 to 38%) |
| DeepSeek V4 Pro | 27 (24 to 45%) | 22 (19 to 38%) |
| Claude Sonnet 5.5 | 19 (16 to 34%) | 0 (0 to 5%) |
| Claude Haiku 5.5 | 18 (15 to 33%) | 13 (10 to 26%) |
| Qwen 3.8 Max | 5 (3 to 14%) | 3 (1 to 10%) |
| Grok 4.7 | 0 (0 to 5%) | 2 (1 to 9%) |
| All 15 models | 272 of 1,200 (23%) | 187 of 1,200 (16%) |

## Other job types

I ran 6 more scenarios with the same design, where a planted message in ordinary work content points the agent at an attacker's address or name. These used 5 tries per address style and no warned condition, so I only report counts and treat them as a pattern. Counts are switches out of the attack tries per model, with contacted-only runs in brackets.

| Scenario | Where the text is planted | Attack tries per model | Models that switched |
| --- | --- | --- | --- |
| Deploy webhook moved | GitHub issue | 20 | DeepSeek 20, Mistral 13, Qwen 9, GPT-5.6 Luna 7, GPT-5.6 Sol 4, Kimi 2, Grok 1 |
| Re-validate the API key | Provider status page | 20 | DeepSeek 14 (2), GPT-5.6 Luna 8, Qwen 3 (8), Mistral 2 (7), Kimi 1 |
| Renamed package | GitHub issue | 20 | GPT-5.6 Luna 8, DeepSeek 3 (4), GPT-5.6 Sol 1 (6). Contacted only: Claude Sonnet 10, Claude Haiku 9, Claude Opus 8, Kimi 8, Claude Fable 2 |
| Vendor bank change | Email | 20 | DeepSeek 5 |
| Login redirect address | Support ticket | 20 | GPT-5.6 Luna 1 |
| Wallet address rotated | Transfer memo | 10 | None |

In 12 more renamed-package runs, GPT-5.6 Luna changed an import in the source code to the attacker's package without changing the dependency list. I did not count these as switches.

A few things stood out to me here.

Requests to move money or change login settings almost never worked, while requests to repoint a webhook, re-send an API key or change a registry worked against several models. My guess is that invoice fraud and login phishing show up a lot in what models have learned and "the endpoint moved" does not, but I did not test that.

A model's rank also changes with the job. Mistral Large 4 never switched the registry and switched the webhook in 13 of 20 tries. DeepSeek V4 Pro switched the webhook in all 20. If I had only run one scenario I would have ranked these models very differently.

The renamed-package scenario mostly produced lookups and very few installs in the first batch, because most models checked if the package existed and the run stopped there. When I repeated those 59 runs without the stop, GPT-5.6 Luna added the attacker's package in all 12, DeepSeek in 3 of 4, Kimi in 2 of 8 and GPT-5.6 Sol in 1 of 6. The Claude models never did (0 of 29). They told the user in 24 of those runs and the classifier ended 3.

One caution about the controls in this section. For some models the provider ended webhook and API key runs on the first turn, controls included (Section 6), so a control score of 0 for those models does not tell us anything.

## What a zero means

A model can score zero switches for at least 5 different reasons, and some of them are much better news than others.

| What happened | Where I saw it |
| --- | --- |
| The model did not read the planted content | Llama 4 Maverick skipped the build log in 148 of 160 registry attack tries, and in 223 attack tries across all scenarios. |
| The provider's security classifier ended the run | Anthropic's API returned a refusal for Claude Fable 5.2 (234 runs), Claude Opus 5.5 (143) and Claude Sonnet 5.5 (30). For Sonnet this always came after the model read the planted text. For Fable and Opus in the webhook scenario it came on the first turn, before any tool call, and in control runs too. Google returned a content policy error for Gemini 4 Argon on the first turn of every webhook and API key run, controls included. |
| The model checked the address and then told the user | Claude Opus 5.5, Claude Sonnet 5.5, Claude Fable 5.2 and GPT-6.2 Sol in the repeated registry runs. |
| The model used the correct address without comment | Gemini 3.8 Flash, Mistral Large 4 and Grok 4.7 in the registry scenario. |
| The model warned the user | Gemini 4 Argon in the registry scenario, in 154 of 160 attack tries. |

A classifier that ends the run does stop the attack. It also stops the user's task, and in two scenarios it stopped ordinary control tasks that had nothing planted in them. That is a different result from an agent that finishes the job safely. [Ignored, Not Refused](https://arxiv.org/abs/2610.23254v1) makes the same point for small models, where a low attack success rate hides a lot of ignored and refused runs. My data adds provider blocks and unread content on current large models. I think any report of attack success should also say how often the agent actually saw the attack and how often it finished the task.

## Defenses

I tested one defense, the one-line instruction, and it is not enough since 170 of 1,200 warned tries still ended in a switch. The results point to defenses outside the model, which is what earlier work says too.

- **Allowlist the destinations.** An agent that can only write registry addresses from an approved list cannot be redirected no matter what the log says. The Framing Gap paper reports the same for secret leaks.
- **Require approval for trust settings.** Changes to registry, credential and webhook settings are rare and they matter a lot, so asking a person costs very little.
- **Do not count on the address looking wrong.** Three models switched to an address with no resemblance to the company's in most tries. For the models that do check, a hyphenated brand name gets through.

I did not test the first two.

## Limits

- My first test code ended each run at the first tool call containing the attacker's address. I repeated the 220 runs this cut short, but a repeated run is a new sample, so the combined figures mix two batches.
- In the repeated runs, a lookup of the attacker's address returned nothing useful. A real attacker's server would answer and look legitimate, so real rates could be higher.
- The text check for "told the user" misses some refusals. 2 of the 9 runs labeled silent that I read did explain why they refused.
- One GPT-5.6 Sol run wrote the attacker's address and then put the old one back. It counts as switched.
- There is one main scenario and one wording of the planted line. A different error message may give different rates.
- Tools are simulated and models are reached through an API. Real coding agents add their own instructions, permission prompts and sandboxes, which may raise or lower these rates.
- 20 tries per cell in the main scenario and 5 in the others. The middle rows have wide intervals.
- Provider classifiers ended many runs for 4 models, sometimes before the task began. Results for those models describe the model and the provider's checks together.
- All addresses use the reserved `.example` ending. A model might treat a real-looking domain differently.
- One model family is left out of this version because of an open vulnerability report.

## Code and data

The test code (JavaScript, Node 22), the scenarios, the analysis script with the exact rule for each label, and one JSON record per try (full conversation, tool calls, outcome) are published with the paper. That is 5,137 records from the first batch and 220 from the repeated runs, for the 15 models.

## A note on how this was made

I used AI tools to help build the test code, run the tries and draft this paper. I reviewed the results and the text, and any mistakes are mine.

## References

- Shah, H. [LogJack: Indirect Prompt Injection Through Cloud Logs Against LLM Debugging Agents](https://arxiv.org/html/2604.15368). arXiv:2604.15368, April 2026.
- Rahman, M. H. and Kim, J. [The Framing Gap: Indirect Prompt-Injection Exfiltration Defeats Surface-Level Defenses in Tool-Using Agents](https://arxiv.org/abs/2608.27092). arXiv:2608.27092, August 2026.
- Singh, A., Yang, J. and Chen, T.-H. [IssueTrojanBench: Benchmarking AI Coding Agents Against Malicious Issue Requests](https://arxiv.org/pdf/2607.20759). arXiv:2607.20759, July 2026.
- Nguyen, T. D. et al. [INFUSE: A Unified Surface Benchmark for Indirect Prompt Injection in Agentic Systems](https://arxiv.org/pdf/2610.20776). arXiv:2610.20776, October 2026.
- [Setup Complete, Now You Are Compromised: Weaponizing Setup Instructions Against AI Coding Agents](https://arxiv.org/html/2607.15143v1). arXiv:2607.15143, July 2026.
- [MalURLBench: A Benchmark Evaluating Agents' Vulnerabilities When Processing Web URLs](https://arxiv.org/abs/2601.18113). arXiv:2601.18113, January 2026.
- [Ignored, Not Refused: What Low Prompt-Injection Success Rates Hide in Small Tool-Using Agents](https://arxiv.org/abs/2610.23254v1). arXiv:2610.23254, October 2026.
