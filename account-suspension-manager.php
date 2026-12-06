<?php
/**
 * Plugin Name: Devectus Account Suspension Manager
 * Description: Suspend and reactivate individual WordPress accounts from Users without deleting their content or roles.
 * Version: 1.0.4
 * Requires at least: 6.2
 * Requires PHP: 7.4
 * Author: Devectus
 * License: GPL-2.0-or-later
 * License URI: https://www.gnu.org/licenses/gpl-2.0.html
 * Text Domain: devectus-account-suspension-manager
 *
 * Copyright (C) 2026 Devectus. Distributed without warranty under GPLv2 or later.
 */

defined( 'ABSPATH' ) || exit;

require_once __DIR__ . '/includes/class-asm-service.php';
require_once __DIR__ . '/includes/class-asm-plugin.php';

\Devectus\AccountSuspensionManager\ASM_Plugin::boot();
