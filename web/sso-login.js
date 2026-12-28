// The sign-in page opens every link in the login disclaimer in a new tab, also
// Jellyswarrm's "Sign in with SSO" button. Sign-in belongs in the current tab.
// Without the new tab the web client would take the link for one of its own
// pages, so leave it here instead.
// This entry runs outside Jellyfin's Babel rules. Keep it compatible with TV browsers.
document.addEventListener('click', function (event) {
    if (event.button || event.ctrlKey || event.metaKey || event.shiftKey || event.altKey) return;
    var link = event.target;
    while (link && link.nodeName !== 'A') link = link.parentNode;
    if (!link || !link.classList.contains('jellyswarrm-sso')) return;
    event.preventDefault();
    event.stopImmediatePropagation();
    window.location.assign(link.href);
}, true);
