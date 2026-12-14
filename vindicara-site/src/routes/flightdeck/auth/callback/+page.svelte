<script lang="ts">
  import { onMount } from 'svelte';
  import { goto } from '$app/navigation';
  import { exchangeAuthCode, unlock, authError } from '$lib/console/stores/session';
  import { establishCloudSession } from '$lib/console/stores/cloud';
  import { takeApprovalIntent } from '$lib/console/auth/approval-intent';
  import { abandonApprovalStepUp, completeApprovalStepUp } from '$lib/console/stores/approval';

  let error = $state<string | null>(null);
  let approving = $state(false);

  function returnToSignIn(message: string) {
    authError.set(message);
    void goto(`/flightdeck/sign-in/?error=${encodeURIComponent(message)}`);
  }

  onMount(async () => {
    const params = new URLSearchParams(location.search);
    const code = params.get('code');
    const oauthErr = params.get('error_description') ?? params.get('error');
    // A state that matches a stored approval intent means this is the step-up
    // for an Approve / Deny click, not a sign-in. The intent is consumed here
    // either way, so the same callback URL cannot relay a second time.
    const intent = takeApprovalIntent(params.get('state'));
    if (intent) {
      approving = true;
      if (oauthErr || !code) {
        void goto(abandonApprovalStepUp(intent, oauthErr ?? 'Auth0 returned no authorization code.'));
        return;
      }
      void goto(await completeApprovalStepUp(code, intent));
      return;
    }
    if (oauthErr) { error = oauthErr; returnToSignIn(oauthErr); return; }
    if (!code) {
      const message = 'No authorization code returned from Auth0.';
      error = message;
      returnToSignIn(message);
      return;
    }
    try {
      const token = await exchangeAuthCode(code);
      unlock(token);
      // Trade the identity for this person's workspace (created on first
      // sign-in). A minted key means a first visit: land on Keys and show it.
      await establishCloudSession(token);
      // Home handles both cases: it reveals a freshly minted key when there is
      // one, offers to issue one when there is not, and polls for the first
      // run either way. Sending first-time users to Keys and returning users to
      // Runs meant nobody ever saw it.
      goto('/flightdeck');
    } catch (e) {
      error = e instanceof Error ? e.message : 'Sign-in failed.';
      returnToSignIn(error);
    }
  });
</script>

<div class="cb">
  {#if error}<div class="err">{error}</div><a class="back" href="/flightdeck">Back to FlightDeck</a>
  {:else if approving}Sending your decision...{:else}Completing sign-in...{/if}
</div>
<style>
  .cb { display:grid; place-items:center; gap:14px; height:100vh; font-family:var(--mono,monospace); color:#f4f5f9; padding:24px; text-align:center; }
  .err { color:#ffd0d4; font-weight:600; max-width:520px; line-height:1.5; }
  .back { color:#f4f5f9; text-decoration:underline; }
</style>
