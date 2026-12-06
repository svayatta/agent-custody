<?php
// The test suite calls the door class through this file. It reads calls as JSON on stdin and writes each result as
// JSON on stdout. It is not in the plugin zip.
//
// A call is { "fn": name, "args": [...] }. For a function that makes an HTTP request, the call gives the answer:
// "http": { "status": 200, "body": "..." }, or "http": { "error": "..." } for no answer. The result has the request
// that the function made.
//
// A call with "wordpress" runs a hook of the plugin file in the stand-in for WordPress below: `fn` is the name of the
// action or the filter, and `args` are its arguments. "wordpress" gives `options`, the request (`server`, `post`,
// `pagenow`), values that replace filters (`filters`), filters of another plugin (`add_filter`: a list of the name, a
// function name, and the priority), rows of the receipt table (`rows`), and `transients` (each a `value` and the time
// when it `expires`). The rows, the transients, and the filters stay from one call to the next. The result also has
// `died` (the status and the text of a wp_die), `rows`, and `transients`.
require __DIR__ . '/agent-custody-door/includes/class-agent-custody-door.php';

// JSON objects become PHP arrays, but an empty object stays an object: an empty PHP array is a JSON list.
function harness_arrays( $v ) {
	if ( $v instanceof stdClass ) {
		$v = (array) $v;
		if ( ! $v ) {
			return new stdClass();
		}
	}
	return is_array( $v ) ? array_map( 'harness_arrays', $v ) : $v;
}

// ---- the stand-in for the parts of WordPress that the plugin calls ----

define( 'ABSPATH', __DIR__ . '/' );
const MINUTE_IN_SECONDS = 60;
const HOUR_IN_SECONDS   = 3600;
const DAY_IN_SECONDS    = 86400;
$harness = array( 'hooks' => array(), 'filters' => array(), 'options' => array(), 'rows' => array(), 'transients' => array(), 'http' => null );

function add_filter( $name, $fn, $priority = 10 ) {
	$GLOBALS['harness']['hooks'][ $name ][ $priority ][] = $fn;
}
function add_action( $name, $fn, $priority = 10 ) {
	add_filter( $name, $fn, $priority );
}
function apply_filters( $name, $value = null, ...$args ) {
	if ( array_key_exists( $name, $GLOBALS['harness']['filters'] ) ) {
		return $GLOBALS['harness']['filters'][ $name ];
	}
	$hooks = isset( $GLOBALS['harness']['hooks'][ $name ] ) ? $GLOBALS['harness']['hooks'][ $name ] : array();
	ksort( $hooks );
	foreach ( $hooks as $fns ) {
		foreach ( $fns as $fn ) {
			$value = $fn( $value, ...$args );
		}
	}
	return $value;
}
function __return_true() {
	return true;
}
function register_activation_hook() {}
function register_deactivation_hook() {}
function get_option( $name, $default = false ) {
	return isset( $GLOBALS['harness']['options'][ $name ] ) ? $GLOBALS['harness']['options'][ $name ] : $default;
}
function wp_parse_args( $args, $defaults ) {
	return array_merge( $defaults, $args );
}
// As in WordPress, a transient is good until the second when it expires, and one with no expiry stays.
function get_transient( $key ) {
	$t = isset( $GLOBALS['harness']['transients'][ $key ] ) ? $GLOBALS['harness']['transients'][ $key ] : null;
	return $t && ( ! $t['expires'] || $t['expires'] >= time() ) ? $t['value'] : false;
}
function set_transient( $key, $value, $expiration = 0 ) {
	$GLOBALS['harness']['transients'][ $key ] = array( 'value' => $value, 'expires' => $expiration ? time() + $expiration : 0 );
	return true;
}
function __( $text ) {
	return $text;
}
function esc_html( $text ) {
	return $text;
}
function esc_html__( $text ) {
	return $text;
}
function wp_unslash( $value ) {
	return $value;
}
function wp_json_encode( $value, $flags = 0 ) {
	return json_encode( $value, $flags );
}
function wp_parse_url( $url, $component = -1 ) {
	return parse_url( $url, $component );
}
function home_url() {
	return 'https://shop.example/';
}
function rest_get_url_prefix() {
	return 'wp-json';
}
function is_user_logged_in() {
	return false;
}
class WP_Error {
	public $code;
	public $message;
	public function __construct( $code = '', $message = '' ) {
		$this->code    = $code;
		$this->message = $message;
	}
	public function get_error_message() {
		return $this->message;
	}
}
function is_wp_error( $value ) {
	return $value instanceof WP_Error;
}
class Harness_Died extends Exception {}
function wp_die( $message, $title = '', $args = array() ) {
	throw new Harness_Died( $message, $args['response'] );
}
function wp_remote_request( $url, $args ) {
	$GLOBALS['harness']['requests'][] = array( 'method' => $args['method'], 'url' => $url, 'timeout' => $args['timeout'] );
	$canned = $GLOBALS['harness']['http'];
	return isset( $canned['error'] ) ? new WP_Error( 'http', $canned['error'] ) : $canned;
}
function wp_remote_retrieve_response_code( $res ) {
	return $res['status'];
}
function wp_remote_retrieve_body( $res ) {
	return $res['body'];
}
// The receipt table as an array: acd_pending counts the refused receipts in the queue, and the flush reads the queue in
// the order of the rows. Other queries find nothing.
class Harness_Wpdb {
	public $prefix = 'wp_';
	public function prepare( $query ) {
		return $query;
	}
	public function query() {
		return 0;
	}
	public function replace( $table, array $row ) {
		$GLOBALS['harness']['rows'][ $row['receipt_id'] ] = $row;
	}
	public function update( $table, array $set, array $where ) {
		$GLOBALS['harness']['rows'][ $where['receipt_id'] ] = $set + $GLOBALS['harness']['rows'][ $where['receipt_id'] ];
	}
	private function pending() {
		return array_filter( $GLOBALS['harness']['rows'], function ( $row ) {
			return 'pending' === $row['status'];
		} );
	}
	public function get_var( $query ) {
		return false === strpos( $query, 'COUNT(*)' ) ? null : count( array_filter( $this->pending(), function ( $row ) {
			return 'deny' === $row['decision'];
		} ) );
	}
	public function get_results() {
		return array_map( function ( $row ) {
			return (object) $row;
		}, array_values( $this->pending() ) );
	}
}
$wpdb = new Harness_Wpdb();

function harness_wordpress( array $call ) {
	global $harness, $pagenow;
	require_once __DIR__ . '/agent-custody-door/agent-custody-door.php';
	$state                 = $call['wordpress'];
	$harness['options']    = isset( $state['options'] ) ? $state['options'] : array();
	$harness['filters']    = isset( $state['filters'] ) ? $state['filters'] : array();
	$harness['rows']       = isset( $state['rows'] ) ? $state['rows'] : $harness['rows'];
	$harness['transients'] = isset( $state['transients'] ) ? $state['transients'] : $harness['transients'];
	$harness['http']       = isset( $call['http'] ) ? $call['http'] : null;
	$harness['requests']   = array();
	foreach ( isset( $state['add_filter'] ) ? $state['add_filter'] : array() as $filter ) {
		add_filter( ...$filter );
	}
	$_SERVER               = isset( $state['server'] ) ? $state['server'] : array();
	$_GET                  = array();
	$_POST                 = isset( $state['post'] ) ? $state['post'] : array();
	$_REQUEST              = $_POST;
	$pagenow               = isset( $state['pagenow'] ) ? $state['pagenow'] : 'index.php';
	$out                   = array( 'died' => null );
	try {
		$out['result'] = apply_filters( $call['fn'], ...$call['args'] );
	} catch ( Harness_Died $e ) {
		$out['died'] = array( 'status' => $e->getCode(), 'message' => $e->getMessage() );
	}
	return $out + array( 'rows' => $harness['rows'], 'transients' => $harness['transients'], 'requests' => $harness['requests'] );
}

$out = array();
foreach ( harness_arrays( json_decode( stream_get_contents( STDIN ) ) ) as $call ) {
	if ( isset( $call['wordpress'] ) ) {
		$out[] = harness_wordpress( $call );
		continue;
	}
	$requests = array();
	$args     = $call['args'];
	if ( isset( $call['http'] ) ) {
		$canned = $call['http'];
		$args[] = function ( $method, $url, $headers, $body ) use ( $canned, &$requests ) {
			$requests[] = compact( 'method', 'url', 'headers', 'body' );
			if ( isset( $canned['error'] ) ) {
				throw new RuntimeException( $canned['error'] );
			}
			return array( $canned['status'], $canned['body'] );
		};
	}
	try {
		$out[] = array( 'result' => call_user_func_array( array( 'Agent_Custody_Door', $call['fn'] ), $args ), 'requests' => $requests );
	} catch ( Exception $e ) {
		$out[] = array( 'error' => $e->getMessage(), 'requests' => $requests );
	}
}
echo json_encode( $out, JSON_UNESCAPED_SLASHES | JSON_UNESCAPED_UNICODE );
