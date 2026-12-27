// One connector, kept deliberately simple. Each real connector in a bigger
// build would follow this same shape: authUrl/tokenUrl + a tiny tool map.
// This is the piece that was 30 "integrations" in the original plan —
// here it is exactly one, done properly, as the thing to validate first.

export const github = {
  name: 'github',
  authUrl: 'https://github.com/login/oauth/authorize',
  tokenUrl: 'https://github.com/login/oauth/access_token',
  // Only profile access is requested. Repository enumeration is public-only.

  buildAuthUrl({ clientId, redirectUri, state }) {
    const u = new URL(this.authUrl);
    u.searchParams.set('client_id', clientId);
    u.searchParams.set('redirect_uri', redirectUri);
    u.searchParams.set('scope', 'read:user');
    u.searchParams.set('state', state);
    return u.toString();
  },

  async exchangeCode({ clientId, clientSecret, code, redirectUri }) {
    const res = await fetch(this.tokenUrl, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json', Accept: 'application/json' },
      body: JSON.stringify({
        client_id: clientId,
        client_secret: clientSecret,
        code,
        redirect_uri: redirectUri
      })
    });
    const data = await res.json();
    if (!data.access_token) {
      throw new Error('GitHub token exchange failed: ' + JSON.stringify(data));
    }
    return data.access_token;
  },

  // Tools this connector exposes over MCP. Each handler receives the
  // decrypted provider token — it never leaves this function.
  tools: {
    github_list_repos: {
      description: 'List the authenticated GitHub user\'s repositories (name, visibility, updated_at).',
      inputSchema: { type: 'object', properties: {}, additionalProperties: false },
      async handler(token) {
        const profile = await fetch('https://api.github.com/user', {
          headers: { Authorization: `Bearer ${token}`, Accept: 'application/vnd.github+json' }
        });
        if (!profile.ok) throw new Error(`GitHub API error: ${profile.status}`);
        const user = await profile.json();
        const res = await fetch(`https://api.github.com/users/${encodeURIComponent(user.login)}/repos?type=public&per_page=20&sort=updated`, {
          headers: { Accept: 'application/vnd.github+json' }
        });
        if (!res.ok) throw new Error(`GitHub API error: ${res.status}`);
        const repos = await res.json();
        return repos.map((r) => ({
          name: r.full_name,
          updated_at: r.updated_at,
          url: r.html_url
        }));
      }
    },
    github_whoami: {
      description: "Return the authenticated GitHub user's login and profile URL.",
      inputSchema: { type: 'object', properties: {}, additionalProperties: false },
      async handler(token) {
        const res = await fetch('https://api.github.com/user', {
          headers: { Authorization: `Bearer ${token}`, Accept: 'application/vnd.github+json' }
        });
        if (!res.ok) throw new Error(`GitHub API error: ${res.status}`);
        const u = await res.json();
        return { login: u.login, name: u.name, url: u.html_url };
      }
    }
  }
};

export const connectors = { github };
