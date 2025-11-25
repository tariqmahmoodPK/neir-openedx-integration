<?php
defined('BASEPATH') OR exit('No direct script access allowed');

class OpenEdxIntegration extends CI_Controller 
{
    // ------------------------------
    // 1. CLASS VARIABLES
    // ------------------------------
    private $openedx_base = "https://epilms.com"; 
    private $default_password = "EPI@2025!";

    private $openedx_client_id     = "openedx_service_client";
    private $openedx_client_secret = "YOUR_STRONG_SECRET_HERE";

    public function __construct() 
    {
        parent::__construct();
        $this->load->library('session');
        $this->load->helper('url');
        $this->load->helper('security');
    }

    // ------------------------------
    // 2. PRIVATE FUNCTIONS (Paste here)
    // ------------------------------

    // A: Check if user exists in Open edX
    private function openedx_get_user($username)
    {
        $url = $this->openedx_base . "/api/user/v1/accounts/" . $username;

        $ch = curl_init($url);
        curl_setopt($ch, CURLOPT_RETURNTRANSFER, true);

        $response = curl_exec($ch);
        $http = curl_getinfo($ch, CURLINFO_HTTP_CODE);
        curl_close($ch);

        if ($http == 200) {
            return json_decode($response, true);
        }

        return false;
    }

    // B: Create user in Open edX
    private function openedx_create_user($username, $email, $fullname)
    {
        $url = $this->openedx_base . "/api/user/v1/accounts";

        $data = [
            "username" => $username,
            "email"    => $email,
            "password" => $this->default_password,
            "fullname" => $fullname,
            "extra_fields" => [
                "neir_user" => true
            ]
        ];

        $json = json_encode($data);

        $ch = curl_init($url);
        curl_setopt($ch, CURLOPT_POST, true);
        curl_setopt($ch, CURLOPT_HTTPHEADER, [
            "Content-Type: application/json"
        ]);
        curl_setopt($ch, CURLOPT_POSTFIELDS, $json);
        curl_setopt($ch, CURLOPT_RETURNTRANSFER, true);

        $response = curl_exec($ch);
        $http = curl_getinfo($ch, CURLINFO_HTTP_CODE);
        curl_close($ch);

        if ($http == 201 || $http == 200) {
            return json_decode($response, true);
        }

        return false;
    }

    // C: Generate Open edX login session URL
    private function openedx_get_login_session($username)
    {
        $url = $this->openedx_base . "/api/user/v1/login_session/";

        $payload = json_encode(["username" => $username]);

        $ch = curl_init($url);
        curl_setopt($ch, CURLOPT_POST, true);
        curl_setopt($ch, CURLOPT_HTTPHEADER, [
            "Content-Type: application/json"
        ]);
        curl_setopt($ch, CURLOPT_POSTFIELDS, $payload);
        curl_setopt($ch, CURLOPT_RETURNTRANSFER, true);

        $response = curl_exec($ch);
        $http = curl_getinfo($ch, CURLINFO_HTTP_CODE);
        curl_close($ch);

        if ($http == 200) {
            return json_decode($response, true)["session_url"];
        }

        return false;
    }

    // ------------------------------
    // 3. PUBLIC FUNCTION
    // ------------------------------

    public function sso_to_openedx()
    {
        // NEIR login must set these session keys
        $username = $this->session->userdata("username");
        $email    = $this->session->userdata("email");
        $fullname = $this->session->userdata("fullname");

        if (!$username) {
            die("Session error: No NEIR login data available.");
        }

        // 1. Check user existence
        $user_exists = $this->openedx_get_user($username);

        // 2. Create if not exist
        if (!$user_exists) {
            $created = $this->openedx_create_user($username, $email, $fullname);

            if (!$created) {
                die("Error: Failed to create user in Open edX.");
            }
        }

        // 3. Generate session login URL
        $session_url = $this->openedx_get_login_session($username);

        if (!$session_url) {
            die("Error: Failed to generate Open edX session.");
        }

        // 4. Redirect user into Open edX
        redirect($session_url);
    }

}

