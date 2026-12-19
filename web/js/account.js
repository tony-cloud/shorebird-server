// ---- Account and service account access ----
const sessionPath = '/auth/api/sessions';
const keyDialog = document.getElementById('keyDialog');
const keyForm = document.getElementById('createKeyForm');
const keySecret = document.getElementById('keySecret');
const createKeyBtn = document.getElementById('createKeyBtn');
const newKeyBtn = document.getElementById('newKeyBtn');
let credentialView = null;
let serviceOrgId = null;

async function signOut() {
    const button = document.getElementById('logoutBtn');
    button.disabled = true;
    button.textContent = 'Signing out…';
    const token = state.token;
    try {
        await api.del(`${sessionPath}/current`);
    } catch {
        if (!state.token || state.token === token) {
            const warning = document.getElementById('loginError');
            warning.textContent = 'Signed out locally. The server did not confirm sign-out. Sign in again to check your active sessions.';
            warning.style.display = 'block';
        }
    } finally {
        if (state.token === token) logout();
        button.disabled = false;
        button.textContent = 'Sign Out';
    }
}

function clearCredentialView() {
    serviceOrgId = null;
    document.getElementById('serviceAccountsCard').hidden = true;
    if (!credentialView) return;
    credentialView.table.replaceChildren();
    credentialView = null;
    state.confirmCallback = null;
    closeModal('confirmModal');
    closeKeyDialog();
}

async function loadServiceAccounts(orgId) {
    serviceOrgId = orgId;
    const card = document.getElementById('serviceAccountsCard');
    const table = document.getElementById('serviceAccountsTable');
    const org = state.organizations.find(m => m.organization.id === orgId);
    document.getElementById('serviceAccountsTitle').textContent = `Service Accounts · ${org.organization.name}`;
    card.hidden = false;
    table.innerHTML = '<div class="loading">Loading service accounts…</div>';
    card.scrollIntoView({ block: 'nearest' });
    try {
        const { service_accounts: accounts } = await api.get(`/organizations/${orgId}/service-accounts`);
        if (serviceOrgId !== orgId) return;
        table.innerHTML = accounts.length ? renderTable(
            ['ID', 'Name', 'Role', 'Actions'],
            accounts.map(account => [
                escapeHtml(account.id), escapeHtml(account.name), escapeHtml(account.role),
                `<a class="btn btn-outline" data-route href="/orgs/${orgId}/settings/service-accounts/${encodeURIComponent(account.id)}">Manage Keys</a>`,
            ])
        ) : '<div class="empty-state"><p>No service accounts in this organization.</p></div>';
    } catch {
        if (serviceOrgId === orgId) table.innerHTML = '<div class="empty-state"><p>Failed to load service accounts.</p></div>';
    }
}

function openCredentialView(page, service) {
    const sessions = page === 'account';
    if (!sessions) {
        document.getElementById('keysTitle').textContent = service
            ? `Organization ${service.orgId} · Service Account ${service.accountId}`
            : 'Personal API Keys';
        const back = document.getElementById('keysBackLink');
        back.href = service ? '/#organizations' : '/account';
        back.textContent = service ? 'Back to Organizations' : 'Back to Account';
    }
    credentialView = {
        sessions,
        path: sessions ? sessionPath : service
            ? `/organizations/${service.orgId}/service-accounts/${service.accountId}/keys`
            : '/auth/api/api-keys',
        field: sessions ? 'sessions' : service ? 'keys' : 'api_keys',
        table: document.getElementById(sessions ? 'sessionsTable' : 'keysTable'),
    };
    loadCredentials(credentialView);
}

function formatCredentialDate(value) {
    return value ? new Date(value).toLocaleString() : 'Never';
}

async function loadCredentials(view) {
    const { table, sessions, path, field } = view;
    newKeyBtn.disabled = true;
    table.innerHTML = '<div class="loading">Loading…</div>';
    try {
        const response = await api.get(path);
        if (credentialView !== view) return;
        const items = response[field];
        if (!items.length) {
            table.innerHTML = sessions
                ? '<div class="empty-state"><p>No active sessions.</p></div>'
                : '<div class="empty-state"><p>No API keys yet.</p></div>';
        } else {
            const headers = sessions
                ? ['Session', 'IP Address', 'Last Used', 'Actions']
                : ['Name', 'Created', 'Last Used', 'Expires', 'Actions'];
            table.innerHTML = renderTable(headers, items.map(item => {
                const cells = sessions ? [
                    `${escapeHtml(item.name || 'Session')} ${item.is_current ? '<span class="badge badge-success">Current</span>' : ''}
                     <div class="form-hint">${escapeHtml(item.user_agent || '')}</div>`,
                    escapeHtml(item.ip_address || '-'), formatCredentialDate(item.last_used_at),
                ] : [
                    `${escapeHtml(item.name)}<div class="form-hint">ID ${escapeHtml(item.id)}</div>`,
                    formatCredentialDate(item.created_at), formatCredentialDate(item.last_used_at),
                    formatCredentialDate(item.expires_at),
                ];
                cells.push('<button class="btn btn-outline">Revoke</button>');
                return cells;
            }));
            table.querySelectorAll('button').forEach((button, index) => {
                button.addEventListener('click', () => confirmRevocation(view, items[index], button));
            });
        }
        newKeyBtn.disabled = false;
    } catch (error) {
        if (credentialView !== view) return;
        table.innerHTML = '<div class="empty-state"><p></p><button class="btn btn-outline">Retry</button></div>';
        table.querySelector('p').textContent = `Failed to load ${sessions ? 'sessions' : 'API keys'}. ${error.message}`;
        table.querySelector('button').onclick = () => loadCredentials(view);
    }
}

function confirmRevocation(view, item, button) {
    const current = view.sessions && item.is_current;
    const token = state.token;
    const type = view.sessions ? 'Session' : 'API Key';
    const message = current ? 'Revoking this session will sign you out.' :
        `Revoke “${item.name || type}”? It will stop working immediately.`;
    confirmAction(`Revoke ${type}`, message, async () => {
        button.disabled = true;
        button.textContent = 'Revoking…';
        try {
            await api.del(`${view.path}/${encodeURIComponent(item.id)}`);
            if (current && state.token === token) return logout();
            if (credentialView !== view) return;
            showToast(`${type} revoked`, 'success');
            loadCredentials(view);
        } catch (error) {
            if (credentialView !== view) return;
            button.disabled = false;
            button.textContent = 'Revoke';
            showToast(error.message || 'Revocation failed', 'error');
        }
    }, 'Revoke');
}

// ---- One-time key display ----
function closeKeyDialog() {
    keySecret.textContent = '';
    keyDialog.close();
}

function setCreatingKey(pending) {
    createKeyBtn.disabled = pending;
    createKeyBtn.textContent = pending ? 'Creating…' : 'Create Key';
    document.getElementById('cancelKeyBtn').disabled = pending;
}

newKeyBtn.addEventListener('click', () => {
    keyForm.reset();
    setCreatingKey(false);
    document.getElementById('keyDays').disabled = false;
    document.getElementById('keyDialogTitle').textContent = 'New API Key';
    document.getElementById('createKeyError').textContent = '';
    document.getElementById('copyKeyStatus').textContent = '';
    document.getElementById('createdKey').hidden = true;
    keyForm.hidden = false;
    keyDialog.showModal();
});

document.getElementById('keyNeverExpires').addEventListener('change', e => {
    document.getElementById('keyDays').disabled = e.target.checked;
});

keyForm.addEventListener('submit', async e => {
    e.preventDefault();
    if (createKeyBtn.disabled) return;
    const view = credentialView;
    const error = document.getElementById('createKeyError');
    const name = document.getElementById('keyName').value.trim();
    const days = document.getElementById('keyDays');
    if (!name || Array.from(name).length > 64 || /\p{Cc}/u.test(name)) {
        error.textContent = 'Enter 1 to 64 characters without control characters.';
        return;
    }
    const body = { name };
    if (days.disabled) body.expires_in_days = null;
    else if (days.value) body.expires_in_days = days.valueAsNumber;
    setCreatingKey(true);
    error.textContent = '';
    try {
        const { api_key } = await api.post(view.path, body);
        if (credentialView !== view || !keyDialog.open) return;
        if (!api_key) throw new Error();
        keyForm.hidden = true;
        document.getElementById('keyDialogTitle').textContent = 'API Key Created';
        document.getElementById('createdKey').hidden = false;
        keySecret.textContent = api_key;
        document.getElementById('copyKeyBtn').focus();
        loadCredentials(view);
    } catch (cause) {
        if (credentialView !== view) return;
        error.textContent = cause.status === 403
            ? 'You need a console login and permission to create this key. Sign in again or check your role.'
            : 'Could not retrieve the new key. Check the key list before trying again.';
    } finally {
        if (credentialView === view) setCreatingKey(false);
    }
});

document.getElementById('copyKeyBtn').addEventListener('click', async () => {
    const status = document.getElementById('copyKeyStatus');
    try {
        await navigator.clipboard.writeText(keySecret.textContent);
        status.textContent = 'Key copied.';
    } catch {
        status.textContent = 'Select the key and copy it manually.';
    }
});
document.getElementById('closeKeyBtn').addEventListener('click', closeKeyDialog);
document.getElementById('cancelKeyBtn').addEventListener('click', closeKeyDialog);
keyDialog.addEventListener('cancel', e => {
    e.preventDefault();
    if (!createKeyBtn.disabled) closeKeyDialog();
});
window.addEventListener('pagehide', closeKeyDialog);
