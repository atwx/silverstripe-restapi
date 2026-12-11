<!DOCTYPE html>
<html lang="$Lang">
<head>
    <meta charset="utf-8">
    <meta name="viewport" content="width=device-width, initial-scale=1">
    <meta name="robots" content="noindex">
    <title><% if $Error %><%t Atwx\RestApi\OAuth\Consent.ERROR_TITLE 'Connection not possible' %><% else %><%t Atwx\RestApi\OAuth\Consent.TITLE 'Connect {client}' client=$ClientName %><% end_if %> – $AppName</title>
    <style>
        body { font-family: system-ui, sans-serif; background: #f4f4f5; color: #18181b; margin: 0; display: grid; place-items: center; min-height: 100vh; }
        main { background: #fff; max-width: 28rem; margin: 1rem; padding: 2rem; border-radius: 1rem; box-shadow: 0 1px 3px rgb(0 0 0 / .1); }
        h1 { font-size: 1.3rem; margin: 0 0 1rem; }
        p { line-height: 1.5; }
        .muted { color: #71717a; font-size: .9rem; }
        .actions { display: flex; gap: .75rem; margin-top: 1.5rem; }
        .actions a { flex: 1; text-align: center; padding: .7rem 1rem; border-radius: .5rem; text-decoration: none; font-weight: 600; }
        .allow { background: #4f46e5; color: #fff; }
        .deny { background: #e4e4e7; color: #18181b; }
        @media (prefers-color-scheme: dark) {
            body { background: #18181b; color: #f4f4f5; } main { background: #27272a; } .muted { color: #a1a1aa; } .deny { background: #3f3f46; color: #f4f4f5; }
        }
    </style>
</head>
<body>
<main>
    <% if $Error %>
        <h1><%t Atwx\RestApi\OAuth\Consent.ERROR_TITLE 'Connection not possible' %></h1>
        <p>$Error</p>
    <% else %>
        <h1><%t Atwx\RestApi\OAuth\Consent.HEADING '{client} wants to access {app}' client=$ClientName app=$AppName %></h1>
        <p><% if $Context %><%t Atwx\RestApi\OAuth\Consent.INTRO_CONTEXT 'The program can then read and change everything you may see and change in {context}, in your name.' context=$Context %><% else %><%t Atwx\RestApi\OAuth\Consent.INTRO 'The program can then read and change everything you may see and change, in your name.' %><% end_if %></p>
        <p class="muted"><%t Atwx\RestApi\OAuth\Consent.WHO 'Signed in as {name} ({email}). The program returns to {host}. Only agree if you started connecting it yourself.' name=$MemberName email=$MemberEmail host=$ClientHost %></p>
        <p class="muted"><%t Atwx\RestApi\OAuth\Consent.REVOKE 'You can remove the access at any time in your account under the access tokens.' %></p>
        <div class="actions">
            <a class="deny" href="$DenyLink.ATT"><%t Atwx\RestApi\OAuth\Consent.DENY 'Cancel' %></a>
            <a class="allow" href="$AllowLink.ATT"><%t Atwx\RestApi\OAuth\Consent.ALLOW 'Allow' %></a>
        </div>
    <% end_if %>
</main>
</body>
</html>
