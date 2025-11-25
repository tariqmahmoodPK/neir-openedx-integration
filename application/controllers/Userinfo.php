<?php defined('BASEPATH') OR exit('No direct script access allowed');

use Nyholm\Psr7\Response;
use League\OAuth2\Server\Exception\OAuthServerException;

class Userinfo extends CI_Controller
{
    /** @var OAuthServer */
    protected $oauth;

    public function __construct()
    {
        parent::__construct();
        $this->load->library('OAuthServer');
        $this->oauth = $this->oauthserver;
        $this->load->database();
        $this->load->config('oauth2');
    }

    public function index()
    {
        $resourceServer = $this->oauth->getResourceServer();
        $psrRequest     = $this->oauth->getServerRequestFromGlobals();
        $psrResponse    = new Response();

        try {
            // Validate token
            $psrRequest = $resourceServer->validateAuthenticatedRequest($psrRequest);

            $userId = $psrRequest->getAttribute('oauth_user_id');

            // Load user from manage_fdieusers
            $table_users = $this->config->item('oauth2')['table_users'];

            $user = $this->db->get_where($table_users, ['id' => $userId])->row_array();

            if (!$user) {
                $this->output
                    ->set_status_header(404)
                    ->set_content_type('application/json')
                    ->set_output(json_encode(['error' => 'user_not_found']));
                return;
            }

            // Build payload (you can adjust fields as needed)
            $data = [
                'id'            => (int)$user['id'],
                'username'      => $user['username'],
                'email'         => $user['email'],
                'first_name'    => $user['firstName'],
                'organization'  => $user['getorganization'],
                'province'      => $user['ProvinceName'],
                'division'      => $user['DivisionName'],
                'district'      => $user['DistrictName'],
                'userimg'       => $user['userimg'],
                'status'        => $user['status'],
            ];

            $this->output
                ->set_status_header(200)
                ->set_content_type('application/json')
                ->set_output(json_encode($data));

        } catch (OAuthServerException $e) {
            $this->output
                ->set_status_header($e->getHttpStatusCode())
                ->set_content_type('application/json')
                ->set_output($e->getPayload());
        } catch (\Exception $e) {
            $this->output
                ->set_status_header(500)
                ->set_content_type('application/json')
                ->set_output(json_encode([
                    'error'      => 'server_error',
                    'error_desc' => $e->getMessage()
                ]));
        }
    }
}

