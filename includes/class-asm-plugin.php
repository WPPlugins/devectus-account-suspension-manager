<?php
/** Native Users interface and WordPress authentication gates. */
namespace Devectus\AccountSuspensionManager;

use Throwable;
use WP_Session_Tokens;
use WP_User;

defined( 'ABSPATH' ) || exit;

final class ASM_Plugin {
    private static $rejected_cookies = array();
    private static $clearing = false;
    private static $cookies_pending = false;

    public static function boot() {
        add_filter( 'authenticate', array( __CLASS__, 'authenticate' ), PHP_INT_MAX, 3 );
        add_filter( 'wp_authenticate_user', array( __CLASS__, 'password_user' ), PHP_INT_MAX, 2 );
        add_filter( 'determine_current_user', array( __CLASS__, 'current_user' ), PHP_INT_MAX );
        add_action( 'set_current_user', array( __CLASS__, 'clear_current_user' ), PHP_INT_MAX );
        add_action( 'auth_cookie_valid', array( __CLASS__, 'cookie' ), PHP_INT_MAX, 2 );
        add_filter( 'send_auth_cookies', array( __CLASS__, 'send_cookies' ), PHP_INT_MAX, 6 );
        add_filter( 'allow_password_reset', array( __CLASS__, 'password_reset' ), PHP_INT_MAX, 2 );
        add_filter( 'lostpassword_errors', array( __CLASS__, 'lostpassword' ), PHP_INT_MAX, 2 );
        add_filter( 'send_retrieve_password_email', array( __CLASS__, 'send_recovery' ), PHP_INT_MAX, 3 );
        add_action( 'validate_password_reset', array( __CLASS__, 'reset_validation' ), PHP_INT_MAX, 2 );
        add_filter( 'wp_is_application_passwords_available_for_user', array( __CLASS__, 'application_available' ), PHP_INT_MAX, 2 );
        add_action( 'wp_authenticate_application_password_errors', array( __CLASS__, 'application_errors' ), PHP_INT_MAX, 3 );
        add_filter( 'manage_users_columns', array( __CLASS__, 'columns' ) );
        add_filter( 'manage_users_custom_column', array( __CLASS__, 'column' ), 10, 3 );
        add_filter( 'user_row_actions', array( __CLASS__, 'row_actions' ), 10, 2 );
        add_action( 'admin_menu', array( __CLASS__, 'menu' ) );
        add_action( 'admin_post_devectus_asm_change', array( __CLASS__, 'handle' ) );
        add_action( 'admin_notices', array( __CLASS__, 'multisite_notice' ) );
    }

    private static function denied( $state = array() ) {
        if ( isset( $state['status'] ) && 'invalid' === $state['status'] ) {
            return ASM_Service::error( 'unavailable', __( 'Account access is temporarily unavailable. Contact the site administrator.', 'devectus-account-suspension-manager' ) );
        }
        return ASM_Service::error( 'suspended', __( 'This account is suspended. Contact the site administrator.', 'devectus-account-suspension-manager' ) );
    }

    public static function password_user( $user, $password = '' ) {
        if ( ! $user instanceof WP_User ) {
            return $user;
        }
        $state = ASM_Service::state( $user->ID );
        // Core invokes this hook before verifying the password. Preserve its
        // normal incorrect-password result instead of exposing account status.
        return ASM_Service::blocked_state( $state ) && wp_check_password( $password, $user->user_pass, $user->ID ) ? self::denied( $state ) : $user;
    }

    public static function authenticate( $user, $username = '', $password = '' ) {
        if ( $user instanceof WP_User ) {
            $state = ASM_Service::state( $user->ID );
            if ( ASM_Service::blocked_state( $state ) ) {
                return self::denied( $state );
            }
            if ( '' === $username && '' === $password && ! empty( self::$rejected_cookies[ $user->ID ] ) ) {
                return ASM_Service::error( 'session', __( 'This session has expired. Please sign in again.', 'devectus-account-suspension-manager' ) );
            }
            // A successful credential-based sign-in is independent of an old
            // browser cookie. The early password hook must not deny that retry.
            unset( self::$rejected_cookies[ $user->ID ] );
            self::$cookies_pending = false;
        }
        return $user;
    }

    public static function current_user( $user_id ) {
        return $user_id && ( ASM_Service::suspended( $user_id ) || ! empty( self::$rejected_cookies[ $user_id ] ) ) ? 0 : $user_id;
    }

    public static function clear_current_user() {
        global $current_user;
        if ( self::$clearing || ! $current_user instanceof WP_User ) {
            return;
        }
        self::$clearing = true;
        try {
            if ( $current_user->ID && ( ASM_Service::suspended( $current_user->ID ) || ! empty( self::$rejected_cookies[ $current_user->ID ] ) ) ) {
                wp_set_current_user( 0 );
            }
            if ( self::$cookies_pending ) {
                self::$cookies_pending = false;
                // wp_clear_auth_cookie() itself calls get_current_user_id().
                // Only call it after WordPress has assigned $current_user.
                wp_clear_auth_cookie();
                // Core auth_redirect() may validate cookies again later in the
                // same request. Its input must reflect the expired response.
                foreach ( array( 'AUTH_COOKIE', 'SECURE_AUTH_COOKIE', 'LOGGED_IN_COOKIE' ) as $name ) {
                    if ( defined( $name ) ) {
                        unset( $_COOKIE[ constant( $name ) ] );
                    }
                }
            }
        } finally {
            self::$clearing = false;
        }
    }

    public static function cookie( $cookie, $user ) {
        $state = ASM_Service::state( $user->ID );
        try {
            $session = WP_Session_Tokens::get_instance( $user->ID )->get( $cookie['token'] );
        } catch ( Throwable $error ) {
            $session = false;
        }
        if ( ASM_Service::blocked_state( $state ) || ! is_array( $session ) || ( ! empty( $state['revoked_before'] ) && ( ! isset( $session['login'] ) || $session['login'] <= $state['revoked_before'] ) ) ) {
            self::$rejected_cookies[ $user->ID ] = true;
            self::$cookies_pending = true;
        }
    }

    public static function send_cookies( $send, $expire, $expiration, $user_id, $scheme, $token ) {
        // WordPress passes user ID zero when clearing cookies. Always permit
        // that recovery/logout operation unless another callback denied it.
        return $user_id && ASM_Service::suspended( $user_id ) ? false : $send;
    }

    public static function password_reset( $allow, $user_id ) {
        $state = ASM_Service::state( $user_id );
        return ASM_Service::blocked_state( $state ) ? self::recovery_denied() : $allow;
    }

    private static function recovery_denied() {
        return ASM_Service::error( 'recovery', __( 'Unable to process this password reset request. Contact the site administrator.', 'devectus-account-suspension-manager' ) );
    }

    public static function lostpassword( $errors, $user ) {
        // Public recovery must not disclose whether an existing user is
        // suspended. Core's send filter below returns normal confirmation
        // without creating a key or sending mail. Admin actions report refusal.
        if ( ! is_admin() || ! current_user_can( 'edit_users' ) ) {
            return $errors;
        }
        if ( $user instanceof WP_User ) {
            $state = ASM_Service::state( $user->ID );
            if ( ASM_Service::blocked_state( $state ) ) {
                $denied = self::recovery_denied();
                $errors->add( $denied->get_error_code(), $denied->get_error_message() );
            }
        }
        return $errors;
    }

    public static function send_recovery( $send, $login, $user ) {
        return $user instanceof WP_User && ASM_Service::suspended( $user->ID ) ? false : $send;
    }

    public static function reset_validation( $errors, $user ) {
        if ( $user instanceof WP_User ) {
            $state = ASM_Service::state( $user->ID );
            if ( ASM_Service::blocked_state( $state ) ) {
                $denied = self::denied( $state );
                $errors->add( $denied->get_error_code(), $denied->get_error_message() );
            }
            $created = explode( ':', $user->user_activation_key, 2 );
            if ( ! empty( $state['revoked_before'] ) && ( count( $created ) !== 2 || ! ctype_digit( $created[0] ) || (int) $created[0] <= $state['revoked_before'] ) ) {
                $errors->add( 'devectus_asm_reset_expired', __( 'This reset link has expired. Request a new password reset.', 'devectus-account-suspension-manager' ) );
            }
        }
    }

    public static function application_available( $available, $user ) {
        return ASM_Service::suspended( $user->ID ) ? false : $available;
    }

    public static function application_errors( $errors, $user, $item ) {
        $state = ASM_Service::state( $user->ID );
        // A concurrent core metadata write must not revive an old app password.
        $old = ! empty( $state['revoked_before'] ) && ( ! isset( $item['created'] ) || $item['created'] <= $state['revoked_before'] );
        if ( ASM_Service::blocked_state( $state ) || $old ) {
            $errors->add( 'devectus_asm_unavailable', __( 'This application password is no longer available.', 'devectus-account-suspension-manager' ) );
        }
    }

    private static function can_manage() {
        return ! is_multisite() && current_user_can( 'manage_options' ) && current_user_can( 'edit_users' );
    }

    public static function columns( $columns ) {
        if ( self::can_manage() ) {
            $columns['devectus_asm_status'] = __( 'Account access', 'devectus-account-suspension-manager' );
        }
        return $columns;
    }

    public static function column( $value, $column, $user_id ) {
        if ( 'devectus_asm_status' !== $column || ! self::can_manage() ) {
            return $value;
        }
        $state = ASM_Service::state( $user_id );
        if ( isset( $state['status'] ) && 'invalid' === $state['status'] ) {
            return esc_html__( 'Access unavailable', 'devectus-account-suspension-manager' );
        }
        if ( ! ASM_Service::blocked_state( $state ) ) {
            return esc_html__( 'Active', 'devectus-account-suspension-manager' );
        }
        if ( empty( $state['revocation_complete'] ) && ASM_Service::lock_info() ) {
            return esc_html__( 'Suspended — account change locked', 'devectus-account-suspension-manager' );
        }
        return empty( $state['revocation_complete'] ) ? esc_html__( 'Suspended — revocation needs retry', 'devectus-account-suspension-manager' ) : esc_html__( 'Suspended', 'devectus-account-suspension-manager' );
    }

    private static function url( $user_id ) {
        return add_query_arg( array( 'page' => 'devectus-asm-account', 'user_id' => (int) $user_id ), admin_url( 'users.php' ) );
    }

    public static function row_actions( $actions, $user ) {
        if ( self::can_manage() && current_user_can( 'edit_user', $user->ID ) ) {
            $actions['devectus_asm_account'] = '<a href="' . esc_url( self::url( $user->ID ) ) . '">' . esc_html__( 'Account access', 'devectus-account-suspension-manager' ) . '</a>';
        }
        return $actions;
    }

    public static function menu() {
        if ( self::can_manage() ) {
            $hook = add_submenu_page( 'users.php', __( 'Account access', 'devectus-account-suspension-manager' ), __( 'Account access', 'devectus-account-suspension-manager' ), 'manage_options', 'devectus-asm-account', array( __CLASS__, 'page' ) );
            if ( $hook ) {
                add_action( 'load-' . $hook, array( __CLASS__, 'prepare_page' ) );
            }
            // Keep a valid Users parent without a target-less sidebar link.
            remove_submenu_page( 'users.php', 'devectus-asm-account' );
        }
    }

    private static function target_id( $source ) {
        if ( ! isset( $source['user_id'] ) || ! is_string( $source['user_id'] ) && ! is_int( $source['user_id'] ) ) {
            return 0;
        }
        $id = filter_var( $source['user_id'], FILTER_VALIDATE_INT, array( 'options' => array( 'min_range' => 1 ) ) );
        return false === $id ? 0 : $id;
    }

    public static function prepare_page() {
        global $title;
        $id = self::target_id( $_GET );
        if ( ! self::can_manage() || ! current_user_can( 'edit_user', $id ) || ! get_userdata( $id ) ) {
            wp_die( esc_html__( 'You cannot manage this account.', 'devectus-account-suspension-manager' ), '', array( 'response' => 403 ) );
        }
        // Hidden submenu entries cannot supply get_admin_page_title(). Set it
        // and reject bad targets before WordPress emits admin-header.php.
        $title = __( 'Account access', 'devectus-account-suspension-manager' );
    }

    public static function page() {
        self::prepare_page();
        $id = self::target_id( $_GET );
        $user = get_userdata( $id );
        $state = ASM_Service::state( $id );
        $revision = ASM_Service::revision( $state );
        $suspended = ASM_Service::blocked_state( $state );
        echo '<div class="wrap"><h1>' . esc_html__( 'Account access', 'devectus-account-suspension-manager' ) . '</h1>';
        echo '<p><strong>' . esc_html( $user->display_name ) . '</strong> (' . esc_html( $user->user_login ) . ')</p>';
        echo '<p>' . esc_html( self::column( '', 'devectus_asm_status', $id ) ) . '</p>';
        if ( isset( $state['revocation_complete'] ) && true === $state['revocation_complete'] && isset( $_GET['devectus_asm_updated'], $_GET['devectus_asm_notice'] ) && '1' === $_GET['devectus_asm_updated'] && is_string( $_GET['devectus_asm_notice'] ) && wp_verify_nonce( sanitize_text_field( wp_unslash( $_GET['devectus_asm_notice'] ) ), 'devectus_asm_updated_' . $id . '_' . $revision ) ) {
            echo '<div class="notice notice-success"><p>' . esc_html__( 'Account access updated.', 'devectus-account-suspension-manager' ) . '</p></div>';
        }
        echo '<p>' . esc_html__( 'Suspension preserves this account, its roles and content. It blocks WordPress sign-in and password recovery. Existing sessions, application passwords and reset links are revoked permanently. Reactivation requires a fresh sign-in; integrations need new application passwords.', 'devectus-account-suspension-manager' ) . '</p>';
        echo '<p>' . esc_html__( 'Direct third-party SSO or authentication that bypasses WordPress may need separate controls. Requests already running cannot be undone.', 'devectus-account-suspension-manager' ) . '</p>';
        $operations = $suspended ? array( 'suspend' => __( 'Retry revocation', 'devectus-account-suspension-manager' ), 'reactivate' => __( 'Reactivate account', 'devectus-account-suspension-manager' ) ) : array( 'suspend' => __( 'Suspend account', 'devectus-account-suspension-manager' ) );
        $lock = ASM_Service::lock_info();
        if ( $lock ) {
            echo '<div class="notice notice-info"><p>' . esc_html__( 'An account change is in progress or awaiting recovery. Actions are temporarily unavailable. Refresh shortly; if this persists, ask the site maintainer to inspect the lock.', 'devectus-account-suspension-manager' ) . '</p></div>';
            $operations = array();
        }
        if ( isset( $state['status'] ) && 'invalid' === $state['status'] ) {
            echo '<div class="notice notice-error"><p>' . esc_html__( 'The account state could not be read safely. Account actions are unavailable until the site maintainer checks storage and account metadata.', 'devectus-account-suspension-manager' ) . '</p></div>';
            $operations = array();
        }
        foreach ( $operations as $operation => $label ) {
            $allowed = ASM_Service::permitted( $id, $operation );
            if ( is_wp_error( $allowed ) ) {
                echo '<p>' . esc_html( $allowed->get_error_message() ) . '</p>';
                continue;
            }
            echo '<form method="post" action="' . esc_url( admin_url( 'admin-post.php' ) ) . '">';
            echo '<input type="hidden" name="action" value="devectus_asm_change"><input type="hidden" name="user_id" value="' . esc_attr( $id ) . '"><input type="hidden" name="operation" value="' . esc_attr( $operation ) . '">';
            echo '<input type="hidden" name="revision" value="' . esc_attr( $revision ) . '">';
            wp_nonce_field( 'devectus_asm_' . $operation . '_' . $id . '_' . $revision );
            echo '<p><label><input type="checkbox" name="confirm" value="1" required> ' . esc_html__( 'I confirm this account action and permanent credential revocation.', 'devectus-account-suspension-manager' ) . '</label></p>';
            submit_button( $label, 'reactivate' === $operation ? 'primary' : 'secondary' );
            echo '</form>';
        }
        echo '<details><summary>' . esc_html__( 'Activity and support details', 'devectus-account-suspension-manager' ) . '</summary><p>' . esc_html__( 'Latest 100 events, in UTC. Actor IDs refer to WordPress user accounts. No passwords, tokens, IP addresses or free-text notes are stored.', 'devectus-account-suspension-manager' ) . '</p>';
        if ( $lock ) {
            echo '<p>' . esc_html__( 'Account-change lock — acquired (UTC):', 'devectus-account-suspension-manager' ) . ' ' . esc_html( $lock['at'] ) . '; ' . esc_html__( 'actor ID:', 'devectus-account-suspension-manager' ) . ' ' . esc_html( $lock['actor'] ) . '</p>';
        }
        echo '<table class="widefat striped"><thead><tr><th scope="col">' . esc_html__( 'Time (UTC)', 'devectus-account-suspension-manager' ) . '</th><th scope="col">' . esc_html__( 'Event', 'devectus-account-suspension-manager' ) . '</th><th scope="col">' . esc_html__( 'Actor ID', 'devectus-account-suspension-manager' ) . '</th></tr></thead><tbody>';
        foreach ( array_reverse( isset( $state['history'] ) && is_array( $state['history'] ) ? $state['history'] : array() ) as $event ) {
            if ( ! is_array( $event ) || ! isset( $event['at'], $event['event'], $event['actor'] ) || ! is_string( $event['at'] ) || ! is_string( $event['event'] ) || ! is_int( $event['actor'] ) ) {
                continue;
            }
            echo '<tr><td>' . esc_html( $event['at'] ) . '</td><td>' . esc_html( $event['event'] ) . '</td><td>' . esc_html( $event['actor'] ) . '</td></tr>';
        }
        echo '</tbody></table></details><p><a href="' . esc_url( admin_url( 'users.php' ) ) . '">' . esc_html__( 'Back to Users', 'devectus-account-suspension-manager' ) . '</a></p></div>';
    }

    public static function handle() {
        if ( ! isset( $_SERVER['REQUEST_METHOD'] ) || 'POST' !== $_SERVER['REQUEST_METHOD'] ) {
            wp_die( esc_html__( 'POST is required.', 'devectus-account-suspension-manager' ), '', array( 'response' => 405 ) );
        }
        $id = self::target_id( $_POST );
        $operation = isset( $_POST['operation'] ) && is_string( $_POST['operation'] ) ? sanitize_key( wp_unslash( $_POST['operation'] ) ) : '';
        $allowed = ASM_Service::permitted( $id, $operation );
        if ( is_wp_error( $allowed ) ) {
            wp_die( esc_html( $allowed->get_error_message() ), '', array( 'response' => 403 ) );
        }
        $revision = isset( $_POST['revision'] ) && is_string( $_POST['revision'] ) ? wp_unslash( $_POST['revision'] ) : '';
        if ( ! preg_match( '/^[a-f0-9]{64}$/D', $revision ) ) {
            wp_die( esc_html__( 'Return to Users and open a new account access form.', 'devectus-account-suspension-manager' ), '', array( 'response' => 400 ) );
        }
        check_admin_referer( 'devectus_asm_' . $operation . '_' . $id . '_' . $revision );
        if ( ! isset( $_POST['confirm'] ) || '1' !== $_POST['confirm'] ) {
            wp_die( esc_html__( 'Confirm the account action before continuing.', 'devectus-account-suspension-manager' ), '', array( 'response' => 400 ) );
        }
        $result = ASM_Service::change( $id, $operation, $revision );
        if ( is_wp_error( $result ) ) {
            wp_die( esc_html( $result->get_error_message() ), '', array( 'response' => 409, 'back_link' => true ) );
        }
        $state = ASM_Service::state( $id );
        $url = self::url( $id );
        if ( isset( $state['revocation_complete'] ) && true === $state['revocation_complete'] ) {
            $notice = wp_create_nonce( 'devectus_asm_updated_' . $id . '_' . ASM_Service::revision( $state ) );
            $url = add_query_arg( array( 'devectus_asm_updated' => '1', 'devectus_asm_notice' => $notice ), $url );
        }
        wp_safe_redirect( $url );
        exit;
    }

    public static function multisite_notice() {
        if ( is_multisite() && current_user_can( 'manage_options' ) ) {
            echo '<div class="notice notice-warning"><p>' . esc_html__( 'Account Suspension Manager supports single-site WordPress only. Account changes are disabled on multisite. Previously suspended accounts remain blocked while the plugin is loaded.', 'devectus-account-suspension-manager' ) . '</p></div>';
        }
    }
}
