<?php
defined('BASEPATH') OR exit('No direct script access allowed');

use League\OAuth2\Server\AuthorizationServer;
use League\OAuth2\Server\ResourceServer;
use League\OAuth2\Server\CryptKey;

use League\OAuth2\Server\Grant\PasswordGrant;
use League\OAuth2\Server\Grant\RefreshTokenGrant;

use League\OAuth2\Server\Repositories\ClientRepositoryInterface;
use League\OAuth2\Server\Repositories\AccessTokenRepositoryInterface;
use League\OAuth2\Server\Repositories\ScopeRepositoryInterface;
use League\OAuth2\Server\Repositories\RefreshTokenRepositoryInterface;
use League\OAuth2\Server\Repositories\UserRepositoryInterface;

use League\OAuth2\Server\Entities\EntityInterface;
use League\OAuth2\Server\Entities\ClientEntityInterface;
use League\OAuth2\Server\Entities\AccessTokenEntityInterface;
use League\OAuth2\Server\Entities\RefreshTokenEntityInterface;
use League\OAuth2\Server\Entities\ScopeEntityInterface;
use League\OAuth2\Server\Entities\UserEntityInterface;

use Psr\Http\Message\ServerRequestInterface;
use Nyholm\Psr7\Response;

use Lcobucci\JWT\Builder;
use Lcobucci\JWT\Signer\Rsa\Sha256;
use Lcobucci\JWT\Signer\Key;

/**
 * ===========================================================
 * Base entity – guarantees getIdentifier/setIdentifier
 * ===========================================================
 */
abstract class BaseEntity 
{
    /** @var string|null */
    protected $identifier;

    public function getIdentifier()
    {
        return $this->identifier;
    }

    public function setIdentifier($identifier)
    {
        $this->identifier = $identifier;
    }
}

/**
 * ===========================================================
 * MAIN LIBRARY CLASS – OAuthServer
 * ===========================================================
 */
class OAuthServer
{
    /** @var AuthorizationServer */
    protected $authServer;

    /** @var ResourceServer */
    protected $resourceServer;

    /** @var CI_DB_query_builder */
    protected $db;

    public function __construct()
    {
        $CI =& get_instance();
        $CI->load->database();
        $this->db = $CI->db;

        // Repositories
        $clientRepository       = new ClientRepository($this->db);
        $accessTokenRepository  = new AccessTokenRepository($this->db);
        $scopeRepository        = new ScopeRepository($this->db);
        $userRepository         = new UserRepository($this->db);
        $refreshTokenRepository = new RefreshTokenRepository($this->db);

        // Paths to keys (ensure files exist and are readable)
        $privateKey = new CryptKey(APPPATH . 'keys/private.key', null, false);
        $publicKey  = new CryptKey(APPPATH . 'keys/public.key', null, false);

        // Encryption key (put in env/config for production)
        $encryptionKey = getenv('OAUTH2_ENCRYPTION_KEY') ?: 'CHANGE_ME_TO_A_RANDOM_32_CHAR_KEY';

        // Authorization Server
        $this->authServer = new AuthorizationServer(
            $clientRepository,
            $accessTokenRepository,
            $scopeRepository,
            $privateKey,
            $encryptionKey
        );

        // Password grant
        $passwordGrant = new PasswordGrant(
            $userRepository,
            $refreshTokenRepository
        );
        $passwordGrant->setRefreshTokenTTL(new \DateInterval('P1M')); // 1 month

        $this->authServer->enableGrantType(
            $passwordGrant,
            new \DateInterval('PT1H') // 1 hour access token
        );

        // Refresh token grant
        $refreshGrant = new RefreshTokenGrant($refreshTokenRepository);
        $refreshGrant->setRefreshTokenTTL(new \DateInterval('P1M'));

        $this->authServer->enableGrantType(
            $refreshGrant,
            new \DateInterval('PT1H')
        );

        // Resource server (for protecting APIs)
        $this->resourceServer = new ResourceServer(
            $accessTokenRepository,
            $publicKey
        );
    }

    /**
     * Handle /oauth/token (POST).
     */
    public function respondToAccessTokenRequest(ServerRequestInterface $request)
    {
        $response = new Response();
        return $this->authServer->respondToAccessTokenRequest($request, $response);
    }

    public function getResourceServer()
    {
        return $this->resourceServer;
    }
}

/**
 * ===========================================================
 * ENTITIES
 * ===========================================================
 */

/**
 * ClientEntity – implements all ClientEntityInterface methods.
 */
class ClientEntity extends BaseEntity implements ClientEntityInterface
{
    /** @var string|null */
    protected $name;

    /** @var string|string[]|null */
    protected $redirectUri;

    /** @var bool */
    protected $isConfidential = true;

    public function getName()
    {
        return $this->name;
    }

    public function setName($name)
    {
        $this->name = $name;
    }

    /**
     * @return string|string[]|null
     */
    public function getRedirectUri()
    {
        return $this->redirectUri;
    }

    /**
     * @param string|string[] $uri
     */
    public function setRedirectUri($uri)
    {
        $this->redirectUri = $uri;
    }

    public function isConfidential()
    {
        return (bool) $this->isConfidential;
    }

    public function setConfidential($confidential)
    {
        $this->isConfidential = (bool) $confidential;
    }
}

/**
 * ScopeEntity – implements ScopeEntityInterface + JsonSerializable.
 */
class ScopeEntity extends BaseEntity implements ScopeEntityInterface, \JsonSerializable
{
    public function jsonSerialize()
    {
        return $this->getIdentifier();
    }
}

/**
 * UserEntity – simple user entity identified by id.
 */
class UserEntity extends BaseEntity implements UserEntityInterface
{
    public function __construct($identifier)
    {
        $this->identifier = $identifier;
    }
}

/**
 * AccessTokenEntity – implements AccessTokenEntityInterface fully.
 */
class AccessTokenEntity extends BaseEntity implements AccessTokenEntityInterface
{
    /** @var ClientEntityInterface */
    protected $client;

    /** @var string|null */
    protected $userIdentifier;

    /** @var \DateTime|null */
    protected $expiryDateTime;

    /** @var ScopeEntityInterface[] */
    protected $scopes = [];

    public function setClient(ClientEntityInterface $client)
    {
        $this->client = $client;
    }

    public function getClient()
    {
        return $this->client;
    }

    public function setUserIdentifier($identifier)
    {
        $this->userIdentifier = $identifier;
    }

    public function getUserIdentifier()
    {
        return $this->userIdentifier;
    }

    public function addScope(ScopeEntityInterface $scope)
    {
        $this->scopes[] = $scope;
    }

    /**
     * @return ScopeEntityInterface[]
     */
    public function getScopes()
    {
        return $this->scopes;
    }

    public function setExpiryDateTime(\DateTime $dateTime)
    {
        $this->expiryDateTime = $dateTime;
    }

    public function getExpiryDateTime()
    {
        return $this->expiryDateTime;
    }

    /**
     * lcobucci/jwt v3.x compatible JWT creation.
     * Suppresses deprecation warnings for integer-based date claims.
     */
    public function convertToJWT(CryptKey $privateKey)
    {
        $signer  = new Sha256();
        $keyPath = $privateKey->getKeyPath();
        $pass    = $privateKey->getPassPhrase() ?: '';

        // file:// style for Key using file path
        $key = new Key('file://' . $keyPath, $pass);

        $now = time();
        $exp = $this->getExpiryDateTime()
            ? $this->getExpiryDateTime()->getTimestamp()
            : ($now + 3600);

        $scopeIdentifiers = [];
        foreach ($this->getScopes() as $scope) {
            $scopeIdentifiers[] = $scope->getIdentifier();
        }

        // Suppress E_USER_DEPRECATED thrown by lcobucci/jwt 3.4 for date claims
        $oldLevel = error_reporting();
        error_reporting($oldLevel & ~E_USER_DEPRECATED);

        $builder = (new Builder())
            ->setId($this->getIdentifier(), true)
            ->setIssuedAt($now)
            ->setExpiration($exp)
            ->set('client_id', $this->getClient()->getIdentifier())
            ->set('scopes', $scopeIdentifiers);

        if ($this->getUserIdentifier() !== null) {
            $builder->set('sub', (string) $this->getUserIdentifier());
        }

        $token = $builder->sign($signer, $key)->getToken();

        // Restore previous error reporting level
        error_reporting($oldLevel);

        return $token;
    }
}

/**
 * RefreshTokenEntity – implements RefreshTokenEntityInterface fully.
 */
class RefreshTokenEntity extends BaseEntity implements RefreshTokenEntityInterface
{
    /** @var AccessTokenEntityInterface */
    protected $accessToken;

    /** @var \DateTime|null */
    protected $expiryDateTime;

    public function setAccessToken(AccessTokenEntityInterface $accessToken)
    {
        $this->accessToken = $accessToken;
    }

    public function getAccessToken()
    {
        return $this->accessToken;
    }

    public function setExpiryDateTime(\DateTime $dateTime)
    {
        $this->expiryDateTime = $dateTime;
    }

    public function getExpiryDateTime()
    {
        return $this->expiryDateTime;
    }
}

/**
 * ===========================================================
 * REPOSITORIES
 * ===========================================================
 */

class ClientRepository implements ClientRepositoryInterface
{
    /** @var CI_DB_query_builder */
    protected $db;

    public function __construct(CI_DB_query_builder $db)
    {
        $this->db = $db;
    }

    /**
     * Must match interface signature.
     */
    public function getClientEntity(
        $clientIdentifier,
        $grantType = null,
        $clientSecret = null,
        $mustValidateSecret = true
    ) {
        $query = $this->db->get_where('oauth_clients', ['client_id' => $clientIdentifier]);
        $row   = $query->row();

        if (!$row) {
            return null;
        }

        if ($mustValidateSecret) {
            if (!hash_equals((string) $row->client_secret, (string) $clientSecret)) {
                return null;
            }
        }

        // Validate grant types if configured
        if (!empty($row->grant_types) && $grantType !== null) {
            $allowedGrants = array_map('trim', explode(',', $row->grant_types));
            if (!in_array($grantType, $allowedGrants, true)) {
                return null;
            }
        }

        $client = new ClientEntity();
        $client->setIdentifier($row->client_id);
        $client->setName($row->name);
        $client->setRedirectUri($row->redirect_uri ?: '');
        $client->setConfidential(true);

        return $client;
    }

    public function validateClient($clientIdentifier, $clientSecret, $grantType)
    {
        $query = $this->db->get_where('oauth_clients', [
            'client_id' => $clientIdentifier,
        ]);
        $row = $query->row();

        if (!$row) {
            return false;
        }

        if (!empty($row->grant_types)) {
            $allowedGrants = array_map('trim', explode(',', $row->grant_types));
            if (!in_array($grantType, $allowedGrants, true)) {
                return false;
            }
        }

        if (!hash_equals((string) $row->client_secret, (string) $clientSecret)) {
            return false;
        }

        return true;
    }
}

class AccessTokenRepository implements AccessTokenRepositoryInterface
{
    /** @var CI_DB_query_builder */
    protected $db;

    public function __construct(CI_DB_query_builder $db)
    {
        $this->db = $db;
    }

    public function getNewToken(ClientEntityInterface $clientEntity, array $scopes, $userIdentifier = null)
    {
        $token = new AccessTokenEntity();
        $token->setClient($clientEntity);

        foreach ($scopes as $scope) {
            $token->addScope($scope);
        }

        if ($userIdentifier !== null) {
            $token->setUserIdentifier($userIdentifier);
        }

        return $token;
    }

    public function persistNewAccessToken(AccessTokenEntityInterface $accessTokenEntity)
    {
        $scopes = $accessTokenEntity->getScopes();
        $scopeIdentifiers = array_map(function (ScopeEntityInterface $s) {
            return $s->getIdentifier();
        }, $scopes);

        $data = [
            'access_token' => $accessTokenEntity->getIdentifier(),
            'client_id'    => $accessTokenEntity->getClient()->getIdentifier(),
            'user_id'      => $accessTokenEntity->getUserIdentifier(),
            'scopes'       => implode(' ', $scopeIdentifiers),
            'expires_at'   => $accessTokenEntity->getExpiryDateTime()
                ? $accessTokenEntity->getExpiryDateTime()->format('Y-m-d H:i:s')
                : null,
            'revoked'      => 0,
        ];

        $this->db->insert('oauth_access_tokens', $data);
    }

    public function revokeAccessToken($tokenId)
    {
        $this->db->where('access_token', $tokenId)
                 ->update('oauth_access_tokens', ['revoked' => 1]);
    }

    public function isAccessTokenRevoked($tokenId)
    {
        $query = $this->db->get_where('oauth_access_tokens', ['access_token' => $tokenId]);
        $row   = $query->row();

        if (!$row) {
            return true; // treat unknown as revoked
        }

        return (bool) $row->revoked;
    }
}

class RefreshTokenRepository implements RefreshTokenRepositoryInterface
{
    /** @var CI_DB_query_builder */
    protected $db;

    public function __construct(CI_DB_query_builder $db)
    {
        $this->db = $db;
    }

    public function getNewRefreshToken()
    {
        return new RefreshTokenEntity();
    }

    public function persistNewRefreshToken(RefreshTokenEntityInterface $refreshTokenEntity)
    {
        $data = [
            'refresh_token' => $refreshTokenEntity->getIdentifier(),
            // You already added `access_token` column (VARCHAR(255)) in DB:
            'access_token'  => $refreshTokenEntity->getAccessToken()->getIdentifier(),
            'expires_at'    => $refreshTokenEntity->getExpiryDateTime()
                ? $refreshTokenEntity->getExpiryDateTime()->format('Y-m-d H:i:s')
                : null,
            'revoked'       => 0,
        ];

        $this->db->insert('oauth_refresh_tokens', $data);
    }

    public function revokeRefreshToken($tokenId)
    {
        $this->db->where('refresh_token', $tokenId)
                 ->update('oauth_refresh_tokens', ['revoked' => 1]);
    }

    public function isRefreshTokenRevoked($tokenId)
    {
        $query = $this->db->get_where('oauth_refresh_tokens', ['refresh_token' => $tokenId]);
        $row   = $query->row();

        if (!$row) {
            return true;
        }

        return (bool) $row->revoked;
    }
}

class ScopeRepository implements ScopeRepositoryInterface
{
    /** @var CI_DB_query_builder */
    protected $db;

    public function __construct(CI_DB_query_builder $db)
    {
        $this->db = $db;
    }

    public function getScopeEntityByIdentifier($identifier)
    {
        $query = $this->db->get_where('oauth_scopes', ['id' => $identifier]);
        $row   = $query->row();

        if (!$row) {
            return null;
        }

        $scope = new ScopeEntity();
        $scope->setIdentifier($row->id);

        return $scope;
    }

    public function finalizeScopes(
        array $scopes,
        $grantType,
        ClientEntityInterface $clientEntity,
        $userIdentifier = null
    ) {
        // Implement scope filtering logic per client/user if needed.
        return $scopes;
    }
}

class UserRepository implements UserRepositoryInterface
{
    /** @var CI_DB_query_builder */
    protected $db;

    public function __construct(CI_DB_query_builder $db)
    {
        $this->db = $db;
    }

    public function getUserEntityByUserCredentials(
        $username,
        $password,
        $grantType,
        ClientEntityInterface $clientEntity
    ) {
        // Adjust table/columns as per NEIR DB
        $query = $this->db->get_where('manage_fdieusers', ['username' => $username]);
        $row   = $query->row();

        if (!$row) {
            return null;
        }

        // Replace with password_verify() if you move to hashed passwords
        if (!hash_equals((string) $row->password, (string) $password)) {
            return null;
        }

        return new UserEntity($row->id);
    }
}
