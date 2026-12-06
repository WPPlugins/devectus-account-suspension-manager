=== Devectus Account Suspension Manager ===
Contributors: devectus
Tags: users, account, suspend, access
Requires at least: 6.2
Tested up to: 7.1
Requires PHP: 7.4
Stable tag: 1.0.4
License: GPLv2 or later
License URI: https://www.gnu.org/licenses/gpl-2.0.html

Suspend and reactivate individual WordPress accounts from Users, preserving their records, roles and content.

== Description ==

Free, standalone account-access administration for single-site WordPress.

* Users > All Users > Account access: confirm and suspend or reactivate one account.
* Blocks standard username/email sign-in, WordPress cookie/current-user authentication, application passwords and standard password recovery while suspended.
* Revokes existing WordPress sessions, application passwords and reset links. Reactivation does not restore them.
* Protects the operator's own account and the last active administrator; checks permissions, nonce and POST server-side.
* Records actor IDs, UTC times and action codes (latest 100 events per account). No stored secrets, telemetry, outbound services or plugin notifications.


== Installation ==

1. Back up the website files and database. Check single-site WordPress 6.2+ and PHP 7.4+.
2. In WordPress, open Plugins > Add Plugin > Upload Plugin and choose the Account Suspension Manager ZIP.
3. Select Install Now, then Activate Plugin. No additional plugin, account, service, theme or API key is required.
4. Open Users > All Users > Account access to manage an eligible account.

Validate the website's login, recovery and integrations on its staging copy before production use. Multisite is unsupported.

== Frequently Asked Questions ==

= How do updates work? =

This build is prepared for WordPress.org distribution. Directory updates become available only after approval and publication under the confirmed plugin slug. No custom updater or external update service is included. Each site administrator controls whether to install updates or enable WordPress automatic updates.

Earlier private ZIP builds explicitly disabled directory updates and used a different folder. Moving to the branded directory build requires a reviewed identity migration with maintenance access, retained suspension metadata and credential revocation. Do not install two active copies, delete metadata or assume WordPress automatically renames the old folder. New directory installations need no bridge update.

= Does suspension delete a user or their content? =

No. It preserves the account, roles, password and content. The user needs a fresh sign-in after reactivation. Integrations need new application passwords.

= What if credential revocation fails? =

The account remains suspended and the action reports incomplete revocation. Resolve storage/session-provider failures and use Retry revocation. Reactivation retries and verifies cleanup before allowing access.

= Does it support SSO or multisite? =

Multisite management is disabled. Direct third-party authentication, SSO, bearer tokens and custom recovery that bypass WordPress require separate controls. In-flight requests cannot be undone. The plugin lock cannot serialize external role edits, account deletion or other tools.

= What happens on deactivation or uninstall? =

Enforcement stops. Metadata/audit history is retained intentionally, including on uninstall. Revoked credentials stay deleted, but normal passwords are unchanged. Reactivation of the plugin restores retained restrictions. Do not deactivate to maintain a suspension.

= Why can a new sign-in fail immediately after reactivation? =

Revocation is conservative at one-second resolution. Wait a second, then sign in or generate a new application password again.

= Can I clear a stuck lock? =

A qualified maintainer must confirm all mutation workers have finished/stopped, back up the database and inspect the lock before deleting the devectus_asm_account_mutation_lock option via WordPress APIs. Do not clear it while a worker may still run.

== Changelog ==

= 1.0.4 =
* Sanitize the account-status notice nonce, use distinct admin identifiers and remove development reports from the installable ZIP. Existing suspension records are preserved.

= 1.0.3 =
* Prepare the plugin for WordPress.org distribution using native WordPress updates.
* Align the package folder and translation domain with the branded directory identity.
* Remove the private-build update opt-out; account-management behavior is unchanged from 1.0.2.
* Document release, upgrade and rollback procedures. Directory publication is pending.

= 1.0.2 =
* Namespace runtime classes to avoid conflicts with other plugins and prevent unrelated same-slug directory updates.
* Defer rejected-cookie cleanup until current-user resolution completes.
* Validate hidden admin pages before headers and set their page title.
* Bound administrator-survivor checks to the active operator rather than scanning every user.
* Preserve incorrect-password privacy and use generic recovery refusals.
* Public blocked-account recovery confirms normally without creating a reset key or sending mail.
* Distinguish locked changes from failed revocation and show lock recovery metadata.

= 1.0.1 =
* Bind confirmations and success notices to the reviewed account state.
* Deny access on unreadable, duplicate or malformed account state; tighten revocation verification.
* Allow fresh credential sign-in after rejected cookies and preserve logout recovery during storage failures.
* Use consistent authentication snapshots and a monotonic revocation cutoff.

= 1.0.0 =
* Initial standalone development build. No site installation or release publication performed.
