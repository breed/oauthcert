// Copies the generated configuration to the clipboard. Kept in a file of its own (and wired up
// here rather than with an onclick attribute) so the pages can be served under a
// Content-Security-Policy that allows no inline script.
document.addEventListener('DOMContentLoaded', function () {
    var button = document.getElementById('copy-config');
    var config = document.getElementById('wireguard-config');
    if (!button || !config) {
        return;
    }
    button.addEventListener('click', function () {
        navigator.clipboard.writeText(config.textContent).then(function () {
            alert('Configuration copied to clipboard!');
        }, function (err) {
            alert('Failed to copy: ' + err);
        });
    });
});
