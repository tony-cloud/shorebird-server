// Authentication links, mail delivery and two-step verification.
const security = (() => {
    const el = id => document.getElementById(id);
    const factorPath = '/auth/api/mfa';
    const canUsePasskeys = !!(window.isSecureContext && window.PublicKeyCredential && navigator.credentials);
    const dialogs = ['inviteDialog', 'confirmPrivateDialog', 'privateInviteDialog', 'acceptInviteDialog', 'mfaDialog', 'resetFactorDialog', 'factorDialog', 'recoveryDialog'].map(el);
    let view = 0;

    function notice(node, message, error = false) {
        node.classList.toggle('failure', error);
        node.textContent = message;
    }

    function badge(node, active, on, off) {
        node.className = active ? 'badge badge-success' : 'badge badge-neutral';
        node.textContent = active ? on : off;
    }

    function clear() {
        view++;
        for (const dialog of dialogs) {
            if (dialog.open) dialog.close();
            dialog.querySelector('form')?.reset();
        }
        el('recoveryCodes').value = '';
        el('privateInviteUrl').value = '';
        el('smtpCard').hidden = true;
        el('smtpForm').reset();
        el('smtpTestForm').reset();
        el('casdoorClientSecret').value = '';
        el('securityOptions').hidden = true;
        el('passkeyList').replaceChildren();
    }
    window.addEventListener('pagehide', clear);

    // Native dialogs keep focus inside the active step and restore it on close.
    for (const dialog of dialogs) {
        const form = dialog.querySelector('form');
        if (!form) continue;
        dialog.querySelector('[data-cancel]').onclick = () => dialog.close();
        dialog.addEventListener('cancel', event => {
            if (form.ariaBusy === 'true') event.preventDefault();
        });
        dialog.addEventListener('close', () => {
            form.reset();
            form.onsubmit = null;
            form.querySelector('.key-error').textContent = '';
        });
    }

    async function runAction(form, action) {
        if (form.ariaBusy === 'true') return;
        const current = view;
        const error = form.querySelector('.key-error');
        error.textContent = '';
        form.ariaBusy = 'true';
        const buttons = form.querySelectorAll('button');
        buttons.forEach(button => button.disabled = true);
        try {
            await action(() => current === view && form.closest('dialog').open);
        } catch (err) {
            if (current === view) error.textContent = err.message || 'Please try again.';
        } finally {
            form.ariaBusy = 'false';
            buttons.forEach(button => button.disabled = false);
        }
    }

    function onSubmit(form, action) {
        form.onsubmit = event => {
            event.preventDefault();
            runAction(form, action);
        };
    }

    el('inviteUserBtn').onclick = () => {
        onSubmit(el('inviteForm'), async active => {
            const email = el('inviteEmail').value.trim();
            await api.post('/admin/invitations', { email });
            if (!active()) return;
            el('inviteDialog').close();
            showToast(`Invitation sent to ${email}`, 'success');
        });
        el('inviteDialog').showModal();
    };

    el('privateInviteBtn').onclick = () => {
        if (!el('inviteForm').reportValidity()) return;
        const email = el('inviteEmail').value.trim();
        el('inviteDialog').close();
        el('privateEmail').textContent = email;
        onSubmit(el('confirmPrivateForm'), async active => {
            const result = await api.post('/admin/invitations', { email, delivery: 'manual', confirm_verified: true });
            if (!active()) return;
            el('confirmPrivateDialog').close();
            el('privateInviteUrl').value = result.invite_url;
            el('copyInviteStatus').textContent = '';
            el('privateInviteDialog').showModal();
            el('copyPrivateInviteBtn').focus();
        });
        el('confirmPrivateDialog').showModal();
    };
    el('copyPrivateInviteBtn').onclick = () => copyValue('privateInviteUrl', 'copyInviteStatus', 'Link copied.');
    el('closePrivateInviteBtn').onclick = () => el('privateInviteDialog').close();
    el('privateInviteDialog').onclose = () => { el('privateInviteUrl').value = ''; };

    function resetFactors(user) {
        if (!state.user?.is_admin || !user) return;
        const dialog = el('resetFactorDialog');
        const { email, id } = user;
        el('resetFactorEmail').textContent = email;
        onSubmit(el('resetFactorForm'), async active => {
            const { reset } = await api.post(`/admin/users/${id}/mfa/reset`, {
                email, current_password: el('resetFactorPassword').value, confirm_reset: el('confirmResetFactor').checked,
            });
            if (!active()) return;
            if (!reset) throw new Error('Could not confirm the reset. Check the account before trying again.');
            dialog.close();
            if (id === state.user.id) {
                logout();
                notice(el('loginNotice'), 'Two-step verification reset. Sign in again to set up a new method.');
                el('loginEmail').value = email;
                el('loginPassword').focus();
            } else {
                showToast(`Two-step verification reset for ${email}. All sessions revoked.`, 'success');
            }
        });
        dialog.showModal();
    }

    function acceptInvite(token) {
        onSubmit(el('acceptInviteForm'), async active => {
            const name = el('inviteName').value.trim();
            if (!name || Array.from(name).length > 128) throw new Error('Enter a name with 1 to 128 characters.');
            const password = el('invitePassword').value;
            if (new TextEncoder().encode(password).length > 72) throw new Error('Choose a shorter password (up to 72 bytes).');
            const { email } = await api.post('/auth/invitations/accept', { token, name, password });
            if (!active()) return;
            el('acceptInviteDialog').close();
            el('loginEmail').value = email || '';
            el('loginPassword').value = '';
            notice(el('loginNotice'), 'Your email is verified. Sign in with your new password.');
            el('loginPassword').focus();
        });
        el('acceptInviteDialog').showModal();
    }

    async function openLink(params) {
        el('loginError').style.display = 'none';
        el('loginNotice').textContent = '';
        if (params.has('invite')) return acceptInvite(params.get('invite'));
        if (params.has('mfa')) return verifySignIn(params.get('mfa'));
        notice(el('loginNotice'), 'Verifying your email…');
        try {
            await api.post('/auth/email/confirm', { token: params.get('verify') });
            notice(el('loginNotice'), 'Email verified. You can sign in now.');
            el('loginEmail').focus();
        } catch (error) {
            notice(el('loginNotice'), error.message || 'Verification failed. Request a new link.', true);
        }
    }

    // SMTP passwords are write-only. A changed destination needs a fresh password.
    function renderSmtp(data) {
        const configured = data.configured;
        badge(el('smtpState'), configured, 'Configured', 'Not configured');
        el('smtpHint').textContent = data.editable
            ? 'Use this server for invitations, verification codes and password resets.'
            : 'To edit saved settings, configure SMTP_MASTER_KEY on the server.';
        el('smtpHost').value = data.host || '';
        el('smtpPort').value = data.port || 587;
        el('smtpTlsMode').value = data.tls_mode || 'starttls';
        el('smtpUsername').value = data.username || '';
        el('smtpPassword').value = '';
        el('smtpPasswordHint').textContent = data.password_set
            ? 'Leave the password blank to keep it. Enter it again if you change the host, port, encryption or username.'
            : 'Leave both credentials blank if your relay does not require authentication.';
        el('smtpFrom').value = data.from || '';
        el('smtpFields').disabled = !data.editable;
        el('smtpTestForm').querySelector('button').disabled = !configured;
        el('smtpTestHint').textContent = configured
            ? 'The test uses your saved settings.' : 'Save a mail server before sending a test.';
    }

    async function loadSmtp() {
        const current = view;
        el('smtpCard').hidden = false;
        el('smtpFields').disabled = true;
        el('smtpTestForm').querySelector('button').disabled = true;
        el('smtpTestTo').value = state.user.email;
        el('smtpState').className = 'badge badge-neutral';
        el('smtpState').textContent = 'Loading…';
        notice(el('smtpStatus'), '');
        try {
            const data = await api.get('/admin/smtp');
            if (view === current) renderSmtp(data);
        } catch {
            if (view !== current) return;
            el('smtpState').textContent = 'Unavailable';
            notice(el('smtpStatus'), 'Could not load SMTP settings. Reopen Settings to try again.', true);
        }
    }

    el('smtpForm').onsubmit = async event => {
        event.preventDefault();
        const fields = el('smtpFields');
        if (fields.disabled) return;
        const current = view;
        const body = {
            host: el('smtpHost').value.trim(), port: el('smtpPort').valueAsNumber,
            tls_mode: el('smtpTlsMode').value, from: el('smtpFrom').value.trim(),
            username: el('smtpUsername').value.trim(),
        };
        if (el('smtpPassword').value) body.password = el('smtpPassword').value;
        fields.disabled = true;
        notice(el('smtpStatus'), 'Saving settings…');
        try {
            const data = await api.request('PUT', '/admin/smtp', body);
            if (current !== view) return;
            renderSmtp(data);
            notice(el('smtpStatus'), 'SMTP settings saved.');
        } catch (error) {
            if (current !== view) return;
            fields.disabled = false;
            notice(el('smtpStatus'), error.message || 'Could not save SMTP settings.', true);
        }
    };

    el('smtpTestForm').onsubmit = async event => {
        event.preventDefault();
        const button = event.target.querySelector('button');
        if (button.disabled) return;
        const current = view;
        button.disabled = true;
        const to = el('smtpTestTo').value.trim();
        notice(el('smtpStatus'), 'Sending test email…');
        try {
            await api.post('/admin/smtp/test', { to });
            if (current === view) notice(el('smtpStatus'), `Test email sent to ${to}.`);
        } catch (error) {
            if (current === view) notice(el('smtpStatus'), error.message || 'Test email failed.', true);
        } finally {
            if (current === view) button.disabled = false;
        }
    };

    // Older WebAuthn implementations need binary fields converted explicitly.
    function decode(value) {
        return Uint8Array.from(atob(value.replace(/-/g, '+').replace(/_/g, '/')), c => c.charCodeAt(0));
    }

    function encode(buffer) {
        let binary = '';
        for (const byte of new Uint8Array(buffer)) binary += String.fromCharCode(byte);
        return btoa(binary).replace(/\+/g, '-').replace(/\//g, '_').replace(/=+$/, '');
    }

    async function usePasskey(options, create) {
        try {
            const parse = create ? PublicKeyCredential.parseCreationOptionsFromJSON : PublicKeyCredential.parseRequestOptionsFromJSON;
            let publicKey;
            if (parse) publicKey = parse.call(PublicKeyCredential, options);
            else {
                publicKey = { ...options, challenge: decode(options.challenge) };
                if (create) publicKey.user = { ...options.user, id: decode(options.user.id) };
                const list = create ? 'excludeCredentials' : 'allowCredentials';
                if (options[list]) publicKey[list] = options[list].map(item => ({ ...item, id: decode(item.id) }));
            }
            const credential = create
                ? await navigator.credentials.create({ publicKey })
                : await navigator.credentials.get({ publicKey });
            if (credential.toJSON) return credential.toJSON();
            const { id, rawId, type, response } = credential;
            const fields = { clientDataJSON: encode(response.clientDataJSON) };
            if (create) {
                fields.attestationObject = encode(response.attestationObject);
                fields.transports = response.getTransports?.();
            } else {
                fields.authenticatorData = encode(response.authenticatorData);
                fields.signature = encode(response.signature);
                if (response.userHandle) fields.userHandle = encode(response.userHandle);
            }
            return { id, rawId: encode(rawId), type, response: fields, clientExtensionResults: credential.getClientExtensionResults() };
        } catch (error) {
            if (error.name === 'InvalidStateError') throw new Error('This passkey is already registered.');
            throw new Error('Passkey verification did not finish. Try again on the secure Shorebird site.');
        }
    }

    async function verifySignIn(challenge, methods) {
        const dialog = el('mfaDialog');
        const form = el('mfaForm');
        const code = el('mfaCode');
        const hint = el('mfaHint');
        const passkey = el('mfaPasskeyBtn');
        const email = el('mfaEmailBtn');
        const recovery = el('mfaRecoveryBtn');
        const submit = form.querySelector('[type=submit]');
        passkey.hidden = email.hidden = recovery.hidden = submit.hidden = true;
        el('mfaCodeGroup').hidden = code.disabled = true;
        email.textContent = 'Email me a code';
        hint.textContent = 'Checking verification methods…';
        dialog.showModal();
        const current = view;
        try {
            if (!methods) ({ methods } = await api.post('/auth/mfa/status', { challenge }));
        } catch {
            hint.textContent = 'This sign-in request is unavailable. Start a new sign-in.';
            return;
        }
        if (!dialog.open || current !== view) return;
        passkey.hidden = !methods?.includes('passkey') || !canUsePasskeys;
        email.hidden = !methods?.includes('email');
        recovery.hidden = !methods?.includes('recovery');
        hint.textContent = passkey.hidden && email.hidden && recovery.hidden
            ? 'No verification method is available here. Try a browser with passkey support on HTTPS or contact your administrator.'
            : 'Choose a verification method to finish signing in.';

        async function verify(body, active) {
            const result = await api.post('/auth/mfa/verify', { challenge, ...body });
            if (!active()) return;
            if (result.redirect_url) {
                const callback = new URL(result.redirect_url);
                if (callback.protocol !== 'http:' || !['localhost', '127.0.0.1', '[::1]'].includes(callback.hostname)
                    || callback.username || callback.password || !callback.port || callback.pathname !== '/callback'
                    || !callback.searchParams.get('code') || callback.hash) {
                    throw new Error('Invalid CLI callback. Restart sign-in in the CLI.');
                }
                location.replace(callback.href);
                return;
            }
            await finishSignIn(result);
        }

        function requestCode(method) {
            const byEmail = method === 'email';
            el('mfaCodeGroup').hidden = code.disabled = submit.hidden = false;
            el('mfaCodeLabel').textContent = byEmail ? 'Email code' : 'Recovery code';
            hint.textContent = byEmail ? 'Enter the six-digit code sent to your email.' : 'Enter one of your unused recovery codes.';
            code.value = '';
            code.inputMode = byEmail ? 'numeric' : 'text';
            code.pattern = byEmail ? '[0-9]{6}' : '.+';
            onSubmit(form, active => verify({ method, code: code.value.trim() }, active));
            code.focus();
        }

        email.onclick = () => runAction(form, async active => {
            await api.post('/auth/mfa/email/send', { challenge });
            if (!active()) return;
            email.textContent = 'Resend email code';
            requestCode('email');
        });
        recovery.onclick = () => {
            form.querySelector('.key-error').textContent = '';
            requestCode('recovery');
        };
        passkey.onclick = () => runAction(form, async active => {
            const { publicKey } = await api.post('/auth/mfa/passkey/begin', { challenge });
            if (!active()) return;
            const credential = await usePasskey(publicKey, false);
            if (active()) await verify({ method: 'passkey', credential }, active);
        });
        dialog.onclose = () => {
            email.onclick = recovery.onclick = passkey.onclick = null;
        };
        form.querySelector('button:not([hidden])')?.focus();
    }

    async function loadFactors() {
        const current = view;
        el('securityStatus').textContent = 'Checking verification methods…';
        el('securityState').className = 'badge';
        el('securityState').textContent = '';
        el('securityOptions').hidden = true;
        try {
            const data = await api.get(factorPath);
            if (current !== view) return;
            renderFactors(data);
            el('securityStatus').textContent = '';
            el('securityOptions').hidden = false;
        } catch {
            if (current === view) el('securityStatus').textContent = 'Could not load verification methods. Reopen Account to try again.';
        }
    }

    function renderFactors(data) {
        const keys = data.passkeys || [];
        const enabled = data.email_enabled || keys.length > 0;
        badge(el('securityState'), enabled, 'On', 'Off');
        const usable = data.passkey_available && canUsePasskeys;
        el('passkeyHint').textContent = usable
            ? 'Confirm sign-in with your device or a security key.'
            : 'Passkeys require a supported browser and a secure server address.';
        el('addPasskeyBtn').disabled = !usable;
        el('addPasskeyBtn').onclick = () => manageFactor('passkeys/begin', 'Add passkey',
            'Choose a name you’ll recognize and confirm your password.', 'Create passkey');
        const list = el('passkeyList');
        list.replaceChildren();
        for (const key of keys) {
            const row = document.createElement('div');
            row.className = 'option-row saved-passkey';
            const name = document.createElement('span');
            name.textContent = key.name;
            const remove = document.createElement('button');
            remove.className = 'btn btn-outline remove-passkey';
            remove.textContent = 'Remove';
            remove.setAttribute('aria-label', `Remove ${key.name}`);
            remove.onclick = () => manageFactor('passkeys/remove', 'Remove passkey',
                `Remove “${key.name}” from this account?` + lastFactorWarning(!data.email_enabled && keys.length === 1), 'Remove', key.id);
            row.append(name, remove);
            list.append(row);
        }
        el('emailHint').textContent = data.email_available
            ? `Receive a six-digit sign-in code at ${state.user.email}.` : 'Email delivery is unavailable. Contact your administrator.';
        el('enableEmailBtn').hidden = data.email_enabled;
        el('enableEmailBtn').disabled = !data.email_available;
        el('disableEmailBtn').hidden = !data.email_enabled;
        el('enableEmailBtn').onclick = () => manageFactor('email/begin', 'Enable email codes',
            `Confirm your password to send a verification code to ${state.user.email}.`, 'Send code');
        el('disableEmailBtn').onclick = () => manageFactor('email/disable', 'Disable email codes',
            'You’ll no longer receive sign-in codes by email.' + lastFactorWarning(!keys.length), 'Disable');
        el('recoveryRow').hidden = !enabled;
        el('recoveryHint').textContent = `${data.recovery_codes_remaining || 0} unused. Save a new set before you run out.`;
        el('regenerateCodesBtn').onclick = () => manageFactor('recovery/regenerate', 'Generate new recovery codes',
            'Your existing recovery codes will immediately stop working.', 'Generate codes');
    }

    function lastFactorWarning(last) {
        return last ? ' This turns off two-step verification and invalidates your recovery codes.' : '';
    }

    function manageFactor(path, title, hint, label, id) {
        const dialog = el('factorDialog');
        const form = el('factorForm');
        const name = el('passkeyName');
        const password = el('factorPassword');
        const code = el('factorCode');
        const submit = el('factorSubmit');
        const passkey = path === 'passkeys/begin';
        el('factorTitle').textContent = title;
        el('factorHint').textContent = hint;
        submit.textContent = label;
        el('passkeyNameGroup').hidden = name.disabled = !passkey;
        el('factorPasswordGroup').hidden = password.disabled = false;
        el('factorCodeGroup').hidden = code.disabled = true;
        let challenge;
        onSubmit(form, async active => {
            const body = { current_password: password.value };
            if (id != null) body.id = id;
            const keyName = name.value.trim();
            if (passkey && (!keyName || Array.from(keyName).length > 64)) throw new Error('Use 1 to 64 characters for the passkey name.');
            let result;
            if (challenge) {
                result = await api.post(factorPath + '/email/finish', { challenge, code: code.value.trim() });
            } else {
                result = await api.post(factorPath + '/' + path, body);
                if (!active()) return;
                password.value = '';
                if (path === 'email/begin') {
                    challenge = result.challenge;
                    el('factorHint').textContent = `Enter the six-digit code sent to ${state.user.email}.`;
                    submit.textContent = 'Verify code';
                    el('factorPasswordGroup').hidden = password.disabled = true;
                    el('factorCodeGroup').hidden = code.disabled = false;
                    code.focus();
                    return;
                }
                if (passkey) {
                    const credential = await usePasskey(result.publicKey, true);
                    if (!active()) return;
                    result = await api.post(factorPath + '/passkeys/finish', { challenge: result.challenge, name: keyName, credential });
                }
            }
            if (!active()) return;
            dialog.close();
            if (result?.recovery_codes?.length) showRecovery(result.recovery_codes);
            else showToast('Verification methods updated', 'success');
            loadFactors();
        });
        dialog.showModal();
        (passkey ? name : password).focus();
    }

    function showRecovery(codes) {
        el('recoveryCodes').value = codes.join('\n');
        el('copyRecoveryStatus').textContent = '';
        el('recoveryDialog').showModal();
        el('copyRecoveryBtn').focus();
    }

    el('copyRecoveryBtn').onclick = () => copyValue('recoveryCodes', 'copyRecoveryStatus', 'Codes copied.');
    el('closeRecoveryBtn').onclick = () => el('recoveryDialog').close();
    el('recoveryDialog').onclose = () => { el('recoveryCodes').value = ''; };

    async function copyValue(id, status, message) {
        try {
            await navigator.clipboard.writeText(el(id).value);
            el(status).textContent = message;
        } catch {
            el(id).select();
            el(status).textContent = 'Copy the selected text manually.';
        }
    }

    return { openLink, verifySignIn, loadFactors, loadSmtp, resetFactors, clear };
})();
