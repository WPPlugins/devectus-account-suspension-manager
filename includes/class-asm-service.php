<?php
/** Account state, authorization and credential revocation. */
namespace Devectus\AccountSuspensionManager;

use Throwable;
use WP_Application_Passwords;
use WP_Error;
use WP_Session_Tokens;

defined( 'ABSPATH' ) || exit;

final class ASM_Service {
    // Retain the existing private meta key so upgrades and rollbacks preserve restrictions.
    const META = '_asm_account_state';
    const LOCK = 'devectus_asm_account_mutation_lock';

    public static function state( $user_id ) {
        global $wpdb;
        // Metadata APIs cannot distinguish an absent record from a failed read.
        // Use a fresh prepared read so cache failures and duplicate rows cannot
        // silently turn a suspended account into an active account.
        $rows = $wpdb->get_results( $wpdb->prepare(
            "SELECT meta_value FROM {$wpdb->usermeta} WHERE user_id = %d AND meta_key = %s LIMIT 2",
            $user_id, self::META
        ), ARRAY_A );
        if ( ! is_array( $rows ) || '' !== $wpdb->last_error || count( $rows ) > 1 ) {
            return array( 'status' => 'invalid' );
        }
        if ( ! $rows ) {
            return array();
        }
        // Do not instantiate objects from a damaged or externally altered row.
        try {
            $state = isset( $rows[0]['meta_value'] ) && is_string( $rows[0]['meta_value'] ) ? @unserialize( $rows[0]['meta_value'], array( 'allowed_classes' => false ) ) : false;
        } catch ( Throwable $error ) {
            $state = false;
        }
        if ( ! is_array( $state ) || ! isset( $state['status'], $state['revocation_complete'], $state['revoked_before'] ) ||
            ! in_array( $state['status'], array( 'active', 'suspended' ), true ) ||
            ! is_bool( $state['revocation_complete'] ) || ! is_int( $state['revoked_before'] ) || $state['revoked_before'] < 1 ) {
            return array( 'status' => 'invalid' );
        }
        return $state;
    }

    public static function revision( $state ) {
        return hash( 'sha256', serialize( $state ) );
    }

    public static function suspended( $user_id ) {
        return self::blocked_state( self::state( $user_id ) );
    }

    public static function blocked_state( $state ) {
        // Unknown/malformed stored states fail closed; an absent record is active.
        return (bool) ( $state && ( ! isset( $state['status'], $state['revocation_complete'] ) || 'active' !== $state['status'] || true !== $state['revocation_complete'] ) );
    }

    public static function error( $code, $message ) {
        return new WP_Error( 'devectus_asm_' . $code, $message );
    }

    public static function lock_info() {
        global $wpdb;
        $rows = $wpdb->get_results( $wpdb->prepare( "SELECT option_value FROM {$wpdb->options} WHERE option_name = %s", self::LOCK ), ARRAY_A );
        if ( ! is_array( $rows ) || '' !== $wpdb->last_error ) {
            return array( 'at' => __( 'Unavailable', 'devectus-account-suspension-manager' ), 'actor' => __( 'Unavailable', 'devectus-account-suspension-manager' ) );
        }
        if ( ! $rows ) {
            return array();
        }
        $owner = json_decode( $rows[0]['option_value'], true );
        return array(
            'at' => isset( $owner['at'] ) && is_string( $owner['at'] ) ? $owner['at'] : __( 'Unknown', 'devectus-account-suspension-manager' ),
            'actor' => isset( $owner['actor'] ) && is_int( $owner['actor'] ) ? $owner['actor'] : __( 'Unknown', 'devectus-account-suspension-manager' ),
        );
    }

    public static function permitted( $target_id, $operation ) {
        if ( is_multisite() ) {
            return self::error( 'multisite', __( 'Account changes are unavailable on multisite.', 'devectus-account-suspension-manager' ) );
        }
        if ( ! in_array( $operation, array( 'suspend', 'reactivate' ), true ) ) {
            return self::error( 'operation', __( 'Invalid account action.', 'devectus-account-suspension-manager' ) );
        }
        $actor = get_current_user_id();
        if ( ! $actor || self::suspended( $actor ) ) {
            return self::error( 'forbidden', __( 'Your account no longer has access. Sign in with an active administrator account.', 'devectus-account-suspension-manager' ) );
        }
        if ( ! current_user_can( 'manage_options' ) || ! current_user_can( 'edit_users' ) || ! current_user_can( 'edit_user', $target_id ) ) {
            return self::error( 'forbidden', __( 'You cannot manage this account.', 'devectus-account-suspension-manager' ) );
        }
        $target = get_userdata( $target_id );
        if ( ! $target ) {
            return self::error( 'missing', __( 'This account no longer exists.', 'devectus-account-suspension-manager' ) );
        }
        if ( 'suspend' === $operation && get_current_user_id() === (int) $target_id ) {
            return self::error( 'self', __( 'You cannot suspend your own account.', 'devectus-account-suspension-manager' ) );
        }
        if ( 'suspend' === $operation && ! self::suspended( $target_id ) && self::administrator( $target ) ) {
            $other_active = false;
            // The active operator is a surviving manager because self-suspension
            // is prohibited. Verify that one account, including custom roles,
            // instead of loading every user on a large existing website.
            foreach ( get_users( array( 'fields' => 'all', 'include' => array( get_current_user_id() ), 'number' => 1 ) ) as $user ) {
                if ( (int) $user->ID !== (int) $target_id && user_can( $user, 'manage_options' ) && user_can( $user, 'edit_users' ) && ! self::suspended( $user->ID ) ) {
                    $other_active = true;
                    break;
                }
            }
            if ( ! $other_active ) {
                return self::error( 'last_admin', __( 'The last active administrator cannot be suspended.', 'devectus-account-suspension-manager' ) );
            }
        }
        return true;
    }

    private static function administrator( $user ) {
        return in_array( 'administrator', (array) $user->roles, true ) || ( user_can( $user, 'manage_options' ) && user_can( $user, 'edit_users' ) );
    }

    private static function save( $user_id, $state ) {
        update_user_meta( $user_id, self::META, $state );
        wp_cache_delete( $user_id, 'user_meta' );
        return self::state( $user_id ) === $state;
    }

    private static function event( &$state, $event, $actor ) {
        $history = isset( $state['history'] ) && is_array( $state['history'] ) ? $state['history'] : array();
        $history[] = array( 'event' => $event, 'actor' => (int) $actor, 'at' => gmdate( 'Y-m-d\TH:i:s\Z' ) );
        $state['history'] = array_slice( $history, -100 );
    }

    /** All plugin state changes are serialized, including the last-admin check.
     * No automatic expiry: a stale worker must never overlap a new lock owner.
     */
    public static function change( $target_id, $operation, $expected_revision ) {
        $allowed = self::permitted( $target_id, $operation );
        if ( is_wp_error( $allowed ) ) {
            return $allowed;
        }
        $owner = wp_json_encode( array( 'token' => wp_generate_uuid4(), 'at' => gmdate( 'c' ), 'actor' => get_current_user_id() ) );
        if ( false !== get_option( 'asm_account_mutation_lock', false ) || ! self::acquire_lock( $owner ) ) {
            return self::error( 'busy', __( 'Another account change is in progress. Retry shortly. If this persists, ask the site maintainer to check the account-change lock.', 'devectus-account-suspension-manager' ) );
        }
        try {
            $result = self::locked_change( $target_id, $operation, $expected_revision );
        } finally {
            $released = self::release_lock( $owner );
        }
        if ( ! $released ) {
            return self::error( 'unlock', __( 'The account action may have completed, but its lock could not be released. Review account status and ask the site maintainer to check the account-change lock.', 'devectus-account-suspension-manager' ) );
        }
        return $result;
    }

    private static function lock_cache_clear() {
        wp_cache_delete( self::LOCK, 'options' );
        wp_cache_delete( 'notoptions', 'options' );
    }

    private static function acquire_lock( $owner ) {
        global $wpdb;
        // add_option() is an upsert, not a mutex. INSERT IGNORE and the core
        // unique option_name index guarantee exactly one inserted row wins.
        $inserted = $wpdb->query( $wpdb->prepare(
            "INSERT IGNORE INTO {$wpdb->options} (option_name, option_value, autoload) VALUES (%s, %s, %s)",
            self::LOCK, $owner, 'no'
        ) );
        self::lock_cache_clear();
        return 1 === $inserted;
    }

    private static function release_lock( $owner ) {
        global $wpdb;
        // An obsolete worker can never delete a replacement owner's lock.
        $deleted = $wpdb->query( $wpdb->prepare(
            "DELETE FROM {$wpdb->options} WHERE option_name = %s AND BINARY option_value = BINARY %s",
            self::LOCK, $owner
        ) );
        self::lock_cache_clear();
        return 1 === $deleted;
    }

    private static function locked_change( $target_id, $operation, $expected_revision ) {
        // Recheck after locking; never trust the confirmation page's old state.
        $allowed = self::permitted( $target_id, $operation );
        if ( is_wp_error( $allowed ) ) {
            return $allowed;
        }
        $actor = get_current_user_id();
        $state = self::state( $target_id );
        if ( isset( $state['status'] ) && 'invalid' === $state['status'] ) {
            return self::error( 'state_unavailable', __( 'The account state could not be read safely. Ask the site maintainer to check storage and account metadata before retrying.', 'devectus-account-suspension-manager' ) );
        }
        if ( ! is_string( $expected_revision ) || ! hash_equals( self::revision( $state ), $expected_revision ) ) {
            return self::error( 'stale', __( 'Account access changed after this form was opened. Return to Users, review the current account status and confirm again.', 'devectus-account-suspension-manager' ) );
        }
        if ( 'reactivate' === $operation && ! self::blocked_state( $state ) ) {
            return self::error( 'already_active', __( 'This account is already active.', 'devectus-account-suspension-manager' ) );
        }
        // Commit the denial before any destructive credential operations.
        $state['status'] = 'suspended';
        $state['revocation_complete'] = false;
        $state['revoked_before'] = max( time(), isset( $state['revoked_before'] ) ? $state['revoked_before'] : 0 );
        $state['revision'] = wp_generate_uuid4();
        self::event( $state, 'suspend' === $operation ? 'suspension_requested' : 'reactivation_requested', $actor );
        if ( ! self::save( $target_id, $state ) ) {
            return self::error( 'storage', __( 'The account state could not be saved. No credential revocation was attempted; verify storage before retrying.', 'devectus-account-suspension-manager' ) );
        }
        $revoked = self::revoke( $target_id );
        if ( ! $revoked ) {
            self::event( $state, 'revocation_incomplete', $actor );
            self::save( $target_id, $state );
            return self::error( 'revocation', __( 'The account remains suspended. Credential revocation could not be verified. Retry revocation before reactivating.', 'devectus-account-suspension-manager' ) );
        }
        $state['revocation_complete'] = true;
        if ( 'reactivate' === $operation ) {
            $state['status'] = 'active';
        }
        self::event( $state, 'reactivate' === $operation ? 'reactivated' : 'suspended', $actor );
        if ( ! self::save( $target_id, $state ) ) {
            return self::error( 'storage', __( 'Credentials were revoked, but the final state could not be verified. Review the account and retry; do not assume it is active.', 'devectus-account-suspension-manager' ) );
        }
        return true;
    }

    private static function revoke( $user_id ) {
        global $wpdb;
        try {
            $sessions = WP_Session_Tokens::get_instance( $user_id );
            $sessions->destroy_all();
            if ( '' !== $wpdb->last_error ) {
                return false;
            }
            $apps = WP_Application_Passwords::delete_all_application_passwords( $user_id );
            if ( '' !== $wpdb->last_error ) {
                return false;
            }
            // Invalidate outstanding WordPress password-reset links as well.
            $reset = wp_update_user( array( 'ID' => $user_id, 'user_activation_key' => '' ) );
            wp_cache_delete( $user_id, 'user_meta' );
            clean_user_cache( $user_id );
            $user = get_userdata( $user_id );
            if ( '' !== $wpdb->last_error || ! is_int( $apps ) || $apps < 0 || (int) $user_id !== $reset || ! $user || '' !== $user->user_activation_key ) {
                return false;
            }
            $remaining_sessions = $sessions->get_all();
            if ( '' !== $wpdb->last_error || array() !== $remaining_sessions ) {
                return false;
            }
            $remaining_apps = WP_Application_Passwords::get_user_application_passwords( $user_id );
            return '' === $wpdb->last_error && array() === $remaining_apps;
        } catch ( Throwable $error ) {
            // Do not store exceptions: third-party handlers can include secrets.
            return false;
        }
    }
}
