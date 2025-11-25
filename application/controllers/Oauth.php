<?php defined('BASEPATH') OR exit('No direct script access allowed');

use Nyholm\Psr7\Response;
use Nyholm\Psr7\ServerRequest;
use Nyholm\Psr7\Factory\Psr17Factory;

class Oauth extends CI_Controller
{
    public function __construct()
    {
        parent::__construct();
        $this->load->library('OAuthServer');
    }

    public function token()
    {
        // PSR-17 factory
        $factory = new Psr17Factory();

        // Build PSR-7 request manually since Diactoros is not installed
	$psrRequest = new ServerRequest(
    		$_SERVER['REQUEST_METHOD'],
		$_SERVER['REQUEST_URI'],
		getallheaders(),
    		file_get_contents('php://input'),
    		'1.1',                 // HTTP version
    		$_SERVER               // server params
	);
        // Attach parsed body for form POST (grant_type, username, password, etc.)
        $psrRequest = $psrRequest->withParsedBody($_POST);

        try {
            // Process OAuth2 request
            $psrResponse = $this->oauthserver->respondToAccessTokenRequest($psrRequest);

            // Emit response
            http_response_code($psrResponse->getStatusCode());

            foreach ($psrResponse->getHeaders() as $name => $values) {
                foreach ($values as $value) {
                    header("$name: $value", false);
                }
            }

            echo (string) $psrResponse->getBody();

        } catch (\Exception $e) {

            http_response_code(400);

            echo json_encode([
                "error" => "invalid_request",
                "error_description" => $e->getMessage()
            ]);
        }
    }
}

