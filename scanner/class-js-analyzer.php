<?php
/**
 * JavaScript and HTML heuristics (Section 23.2): injected scripts, hidden
 * iframes, conditional redirects, scripts loaded from bare IP addresses and
 * scripts inside SVG images. Each rule needs a combination (decoding plus
 * execution, a visitor check plus a redirect), not a keyword. Code is matched as
 * text and never run.
 *
 * @package ManpreetDevWebLogs
 */

defined( 'ABSPATH' ) || exit;

class MDWL_JS_Analyzer {

	/**
	 * @param string $content File content.
	 * @param string $family  js, html, svg or php.
	 * @return array Findings with offset.
	 */
	public static function analyze( $content, $family ) {
		$rules = array(
			array( 'injection', 'high', 'decoded script executed', '/\b(?:eval|Function|setTimeout|setInterval)\s*\(\s*(?:atob|unescape|decodeURIComponent|String\.fromCharCode)\s*\(/', __( 'Decoded text is executed as JavaScript.', 'manpreetdev-web-logs' ) ),
			array( 'injection', 'high', 'document.write of decoded HTML', '/document\.write(?:ln)?\s*\(\s*(?:atob|unescape|decodeURIComponent|String\.fromCharCode)\s*\(/', __( 'Decoded HTML is written into the page, a common way to inject scripts or links.', 'manpreetdev-web-logs' ) ),
			array( 'redirect', 'high', 'conditional redirect', '/(?:document\.referrer|navigator\.userAgent)[^;]{0,200}?(?:google|bing|yahoo|yandex|android|iphone|mobile)[\s\S]{0,300}?(?:window\.location|document\.location|location\.href|location\.replace)\s*(?:=|\()/i', __( 'Visitors coming from a search engine or on a mobile device are redirected elsewhere: a typical sign of a redirect hack.', 'manpreetdev-web-logs' ) ),
			array( 'injection', 'medium', 'hidden iframe', '/<iframe\b(?=[^>]{0,400}?\bsrc\s*=\s*["\']?https?:\/\/)[^>]{0,400}?(?:(?<![\w-])width\s*=\s*["\']?0["\'\s>]|(?<![\w-])height\s*=\s*["\']?[01]["\'\s>]|display\s*:\s*none|visibility\s*:\s*hidden)[^>]{0,400}?>/i', __( 'An invisible iframe loads another page: used to inject ads, miners or exploit kits.', 'manpreetdev-web-logs' ) ),
			array( 'injection', 'high', 'script from IP address', '/(?:<script\b[^>]{0,200}?src\s*=\s*["\']?|\.src\s*=\s*["\'])(?:https?:)?\/\/(?:\d{1,3}\.){3}\d{1,3}[\/:"\']/i', __( 'A script is loaded from a bare IP address instead of a domain, which legitimate code rarely does.', 'manpreetdev-web-logs' ) ),
		);
		if ( 'svg' === $family ) {
			$rules[] = array( 'injection', 'medium', 'script in SVG', '/<script\b|\son(?:load|error|click|mouseover|focus|begin)\s*=/i', __( 'The SVG image contains script, which runs when the image is opened directly in a browser.', 'manpreetdev-web-logs' ) );
		}
		$out = array();
		foreach ( $rules as $r ) {
			if ( preg_match( $r[3], $content, $m, PREG_OFFSET_CAPTURE ) ) {
				$out[] = array(
					'category'    => $r[0],
					'severity'    => $r[1],
					'match_type'  => 'heuristic',
					'threat_name' => 'Heuristic: ' . $r[2],
					'reason'      => $r[4],
					'offset'      => $m[0][1],
				);
			}
		}
		return $out;
	}
}
