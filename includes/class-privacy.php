<?php
/**
 * Sensitive-data masking. Applied to every value before it is stored.
 *
 * It errs towards over-masking: a harmless value shown as [masked] is
 * acceptable, a leaked secret is not.
 *
 * @package ManpreetDevWebLogs
 */

defined( 'ABSPATH' ) || exit;

class MDWL_Privacy {

	const MASK       = '[masked]';
	const MAX_STRING = 1000;
	const MAX_DEPTH  = 8;

	/** A key containing any of these (after lowercasing) is sensitive. */
	const KEY_SUBSTRINGS = array(
		'password', 'passwd', 'passphrase', 'secret', 'token', 'apikey', 'api_key',
		'accesskey', 'access_key', 'privatekey', 'private_key', 'credential', 'cookie',
		'authorization', 'auth_key', 'authkey', 'nonce', 'salt', 'signature',
		'activation_key', 'reset_key', 'license_key', 'licence_key',
		'cvv', 'cvc', 'cardnumber', 'card_number', 'card_num', 'ccnum', 'cc_number', 'iban',
	);

	/** A key with any of these as a whole word (split on _ - . space camelCase) is sensitive. */
	const KEY_TOKENS = array( 'pass', 'pwd', 'pin', 'otp', 'auth', 'sig', 'ssn', 'session' );

	/** Value patterns masked wherever they appear, whatever the key. */
	const VALUE_PATTERNS = array(
		'/-----BEGIN [A-Z ]*PRIVATE KEY-----.*?-----END [A-Z ]*PRIVATE KEY-----/s',
		'/\beyJ[A-Za-z0-9_-]{5,}\.[A-Za-z0-9_-]{5,}\.[A-Za-z0-9_-]{5,}/',            // JWT.
		'/\$(?:P|H)\$[.\/0-9A-Za-z]{31}/',                                         // phpass hash.
		'/\$(?:wp)?\$?2[aby]\$\d\d\$[.\/A-Za-z0-9]{53}/',                          // bcrypt / WP 6.8+ hash.
		'/\$argon2(?:id|i|d)\$[^\s"\']+/',
		'/\b(?:sk|rk)_(?:live|test)_[A-Za-z0-9]{10,}/',                             // Stripe secret keys.
		'/\bAKIA[0-9A-Z]{16}\b/',                                                   // AWS access key ID.
		'/\bgh[pousr]_[A-Za-z0-9]{30,}/',                                           // GitHub tokens.
		'/\bxox[abposr]-[A-Za-z0-9-]{10,}/',                                        // Slack tokens.
		'/\bAIza[0-9A-Za-z_\-]{35}/',                                               // Google API keys.
	);

	/**
	 * Mask a value of any type. Objects are converted to arrays first.
	 *
	 * @param mixed $value Value to mask.
	 * @param int   $depth Current depth.
	 * @return mixed
	 */
	public static function mask( $value, $depth = 0 ) {
		if ( $depth > self::MAX_DEPTH ) {
			return '[depth limit]';
		}
		if ( is_object( $value ) ) {
			$json  = wp_json_encode( $value );
			$value = false === $json ? '[unserializable]' : json_decode( $json, true );
		}
		if ( is_array( $value ) ) {
			$out = array();
			foreach ( $value as $key => $item ) {
				if ( is_string( $key ) && self::is_sensitive_key( $key ) && '' !== $item && null !== $item ) {
					$out[ $key ] = self::MASK;
				} else {
					$out[ $key ] = self::mask( $item, $depth + 1 );
				}
			}
			return $out;
		}
		if ( is_string( $value ) ) {
			return self::mask_string( $value, $depth );
		}
		if ( is_scalar( $value ) || null === $value ) {
			return $value;
		}
		return '[unserializable]';
	}

	/**
	 * Mask secrets inside a string. Serialized and JSON strings are decoded and masked by key.
	 *
	 * @param string $value String to mask.
	 * @param int    $depth Current depth.
	 * @return mixed String, or array when the string was serialized/JSON data.
	 */
	public static function mask_string( $value, $depth = 0 ) {
		if ( is_serialized( $value ) ) {
			// Never instantiate objects from logged data.
			$data = @unserialize( trim( $value ), array( 'allowed_classes' => false ) ); // phpcs:ignore
			if ( false !== $data || 'b:0;' === trim( $value ) ) {
				return self::mask( $data, $depth + 1 );
			}
		}
		$first = substr( ltrim( $value ), 0, 1 );
		if ( '{' === $first || '[' === $first ) {
			$data = json_decode( $value, true );
			if ( is_array( $data ) ) {
				return self::mask( $data, $depth + 1 );
			}
		}

		$value = preg_replace( self::VALUE_PATTERNS, self::MASK, $value );
		$value = preg_replace( '/\bBearer\s+[A-Za-z0-9\-._~+\/]{8,}=*/i', 'Bearer ' . self::MASK, $value );
		$value = preg_replace( '/\bBasic\s+(?=\S*[0-9+\/=])[A-Za-z0-9+\/]{12,}={0,2}/', 'Basic ' . self::MASK, $value );
		// Secrets in URL query strings, e.g. password reset links (?key=...&login=...).
		$value = preg_replace(
			'/([?&](?:key|token|access_token|refresh_token|id_token|password|pass|pwd|api_key|apikey|secret|client_secret|signature|sig|auth|code|nonce|_wpnonce|rp_key)=)[^&#\s"\']+/i',
			'$1' . self::MASK,
			$value
		);
		$value = preg_replace_callback( '/(?<!\d)[2-6](?:[ -]?\d){12,18}(?!\d)/', array( __CLASS__, 'mask_card' ), $value );

		if ( strlen( $value ) > self::MAX_STRING ) {
			$value = wp_html_excerpt( $value, self::MAX_STRING ) . '…[truncated]';
		}
		return $value;
	}

	/**
	 * Whether a field name holds sensitive data.
	 *
	 * @param string $key Field name.
	 */
	public static function is_sensitive_key( $key ) {
		$lower = strtolower( preg_replace( '/([a-z])([A-Z])/', '$1_$2', $key ) );
		foreach ( self::KEY_SUBSTRINGS as $needle ) {
			if ( false !== strpos( $lower, $needle ) ) {
				return true;
			}
		}
		// Trailing digits are dropped so core's pass1/pass2 fields match "pass".
		$tokens = array();
		foreach ( preg_split( '/[^a-z0-9]+/', $lower, -1, PREG_SPLIT_NO_EMPTY ) as $token ) {
			$tokens[] = rtrim( $token, '0123456789' );
		}
		if ( array_intersect( $tokens, self::KEY_TOKENS ) ) {
			return true;
		}

		$extra = array_map( 'strtolower', (array) MDWL_Plugin::setting( 'mask_keys' ) );
		/**
		 * Extra field names to mask, compared case-insensitively and in full.
		 *
		 * @param string[] $extra Field names.
		 */
		$extra = (array) apply_filters( 'mdwl_sensitive_keys', $extra );
		return in_array( strtolower( $key ), $extra, true );
	}

	/**
	 * Partially redact an email address: "john.smith@example.com" → "j***@example.com".
	 * Enough to see that an address changed and to which domain, without storing it.
	 *
	 * @param string $email Email address.
	 */
	public static function redact_email( $email ) {
		$email = (string) $email;
		$at    = strrpos( $email, '@' );
		if ( false === $at || 0 === $at ) {
			return '' === $email ? '' : self::MASK;
		}
		return substr( $email, 0, 1 ) . '***' . substr( $email, $at );
	}

	/**
	 * Replace a Luhn-valid card number with its last four digits.
	 *
	 * @param string[] $m Regex match.
	 */
	private static function mask_card( $m ) {
		$digits = preg_replace( '/\D/', '', $m[0] );
		$len    = strlen( $digits );
		if ( $len < 13 || $len > 19 || ! self::luhn( $digits ) ) {
			return $m[0];
		}
		return '[masked card ending ' . substr( $digits, -4 ) . ']';
	}

	/**
	 * Luhn checksum.
	 *
	 * @param string $digits Digits only.
	 */
	private static function luhn( $digits ) {
		$sum = 0;
		$alt = false;
		for ( $i = strlen( $digits ) - 1; $i >= 0; $i-- ) {
			$n = (int) $digits[ $i ];
			if ( $alt ) {
				$n *= 2;
				if ( $n > 9 ) {
					$n -= 9;
				}
			}
			$sum += $n;
			$alt  = ! $alt;
		}
		return 0 === $sum % 10;
	}
}
