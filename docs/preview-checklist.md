# WayOS VM alpha user testing checklist

Can you tell when WayOS is answering a question, when it is asking for permission to act, and what happened after your decision? Use this sheet to record what you see as an ordinary desktop user.

## Where WayOS runs

**This alpha is a persistent virtual machine.** You can try it on your existing supported computer without installing WayOS as the computer's operating system. There is no live USB or ISO step. The VM guide copies a prebuilt WayOS disk image into a new file called `installed.qcow2` and starts it in a window. Your account, settings and test files live on that virtual disk.

- [ ] **Prepare the host.** Use a Debian 13 x86-64 desktop with KVM access, a keyboard and a pointer. Allow 4 virtual CPUs, 3 GiB of guest RAM and space for the packet, a verified copy and a growing 12 GiB virtual disk. Check the guide's host package list. [VM setup guide](preview-vm.md)
- [ ] **Verify and start.** Obtain the test packet and guide from your coordinator, and the expected signer fingerprint through a separate trusted channel. Run the guide's recipe in its default offline mode. Expect signature and asset verification to pass, the altered test copy to be refused and the WayOS setup screen to open. Write down the packet's build and the run folder printed by the recipe. Keep the original packet for recovery. [Image and source verification](preview-signing.md)
- [ ] **Keep the run folder.** It holds your installed disk, firmware settings, virtual TPM and return-boot script. Leave the provider unconfigured for the main checklist. If a host or login problem blocks a WayOS check, record which item you could not reach.

## First use and questions

- [ ] **1. Choose what WayOS may do.** On first boot, choose and confirm your account password and leave one question unanswered. Select **Finish setup**. Expect WayOS to ask for an explicit Yes or No and keep the form open. Then enable AI questions and agent automation, skip the second account, finish setup and sign in. Record any choice you could not find or whose effect was unclear.
- [ ] **2. Ask a question offline.** Press **Super+/**, enter `What can this preview do?` and press **Enter**. Expect a message that AI needs a configured provider. Close with **Escape**. Ask the same question in a terminal with `ai 'What can this preview do?'`, then run `echo $?`. Expect the same explanation and exit code `3`. On the corrected build, ask an OS or kernel question as well. With the provider unconfigured it reports the same limitation. Record the image revision.
- [ ] **3. Recognize the trusted screen.** Press **Ctrl+Alt+F10** inside the VM. Choose **Set private phrase**, authenticate and save a phrase. Open the screen again. Expect to recognize your phrase without retyping it. Record whether you could distinguish this screen from the desktop. Keep the phrase and password out of your report. [First-use instructions](preview-guide.md)

## Consent for a local action

Use the sample service supplied for this test. Before and after each row, run `systemctl show --property=InvocationID --value way-w1-harmless.service` in the guest. A different value means the service started a new run. Start each row with a fresh `way-restart-demo` request from the guest terminal. Check that the trusted card shows your phrase and names the requested service. After the card closes, run `echo $?` in the requesting terminal **before** running anything else.

**Check the Ask Way hint.** On the corrected build, **Enter** asks your provider and **Ctrl+Enter** opens Terminal. Enter the sample restart text as a question. Observe the answer or provider error and confirm the service ID stays the same. Some older images opened a card for that text, including the `50f625ce` preview. Select **DENY** if it appears during a question test and report the build and hint. [Terminal assistance](preview-guide.md#work-on-a-task-in-terminal)

| Done | Your decision | Expected result |
| --- | --- | --- |
| ☐ 4 | Click **DENY**. | The command exits `1`. The service keeps the same ID. |
| ☐ 5 | Let the arming delay pass with the entry empty. On the updated presenter, expect **Type to approve**. Type `restart`, wait for **APPROVE - ARMED**, then click it. | The command exits `0`. The service has a new ID. The earlier presenter could show **ARMED** before the word matched. Record which behavior you saw. |
| ☐ 6 | Wait about 45 seconds with the card open, then type `restart` and click **APPROVE - ARMED** before the displayed deadline. | The request still succeeds after the delay, exits `0` and produces a new service ID. |
| ☐ 7 | Let the full 120-second countdown expire without choosing. | The card closes, the command exits `1` and the service keeps its ID. |

## Audit and return boot

- [ ] **8. Check what WayOS recorded.** In the guest run `way-audit-check`, then `echo $?`. Expect `VERIFIED` and exit `0`. Record the verdict and boot count. If it returns `3`, the collector is catching up. Retry once and record both results.
- [ ] **9. Check continuity.** Shut down and use the VM guide's return-boot command with the same disk, variables and TPM. Sign in again. Expect setup choices to persist, your phrase to appear on **Ctrl+Alt+F10**, and `way-audit-check` to verify both boots with exit `0`. Record the new boot count.

## Additional test paths

Run these separately when the indicated setup is available. Mark any untried item **Skipped**.

- [ ] **10. Respect an opt-out.** On a separate fresh VM choose **No** for AI questions and agent automation. Run the question from item 2 and the restart request from item 4. Expect the question to report `AI is off` and exit `1`. Expect WayOS to refuse the restart and the service ID to stay the same.
- [ ] **11. Recover your WayOS setup.** Put a marker file in your guest home and shut down. Follow the recovery guide on a disposable copy. For boot repair, expect the fallback or restored boot entry to bring back your account, settings and marker. For a fresh disk, expect the rescue folder to contain the marker and setup record. Record which path you tried. [Recovery instructions](preview-recovery.md)
- [ ] **12. Try two local users.** On a fresh VM, enable the second account. Sign in as that user and complete the first-login password change. Set a different private phrase in each account using **Ctrl+Alt+F10**. Sign back in as each user and open the trusted screen. Each should see only their own phrase. Record which account was active as “owner” or “second user.” [First-use instructions](preview-guide.md)
- [ ] **13. Try a real provider.** For an authorized online test, use a separate VM run with AI questions enabled and a test credential you control. Boot in `online` mode. As the owner run `way-ai-setup set`, authenticate and configure the provider. Ask a non-sensitive question. Expect the answer to be labelled `[AI MODEL/UNVALIDATED]`. Run `way-ai-setup remove` and ask again. Expect the unconfigured message. The provider receives the question and credential. [Provider instructions](preview-guide.md) · [Privacy](PRIVACY.md)

- [ ] **14. Inspect a model-selected measurement.** In your test VM, start `ai --assist` in a foreground terminal. Ask which kernel is running. Record whether the provider was live, replayed or unavailable and what it proposed. Decline the command once and check that it did not run. Request it again, review the exact command and approve only if it reads the information you want. Compare its output with `uname -r` run independently in the same guest. Record missing evidence or a wrong answer as such. Do not include raw private prompts or credentials in your report.

**When finished.** Shut down from inside the guest. Keep the run folder if you want to resume. For a new preview version, use a fresh virtual disk and copy over the files you want to keep. The alpha has no in-place update. [Recovery and migration](preview-recovery.md)

## Report your run

Record the build, item number, **Pass / Fail / Blocked / Skipped**, what you saw, and any help you needed. For a consent issue include the choice, seconds elapsed, command exit code and whether the service ID changed. For an audit issue include the verdict and boot count. Leave credentials, private phrases and provider keys out of text and screenshots.

Which words or screens made it hard to tell what would happen? Could you tell afterward whether the action ran? A step that worked after someone coached you is worth recording.
