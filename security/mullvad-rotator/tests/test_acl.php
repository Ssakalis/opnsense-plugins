<?php

// Session requests go through core Router -> Dispatcher -> ApiControllerBase with
// real ACL, Security, Type and plugin controllers. Only use disposable state.
namespace Phalcon\Translate {
    if (!class_exists(InterpolatorFactory::class)) {
        class InterpolatorFactory
        {
        }
    }
}

namespace OPNsense\Base {
    class ViewTranslator
    {
        public function getLocale()
        {
            return 'C';
        }
    }
}

namespace OPNsense\Auth {
    // Stand-in for the local account database. No real API key is used.
    class AuthenticationFactory
    {
        private $fixture;

        public function get($source)
        {
            verify($source === 'Local API');
            return $this;
        }

        public function authenticate($name, $value)
        {
            $this->fixture = $name;
            return $value === 'fixture';
        }

        public function getLastAuthProperties()
        {
            return ['username' => $this->fixture];
        }
    }
}

namespace OPNsense\Core {
    class AppConfig
    {
        public $application;

        public function __construct()
        {
            $this->application = (object)['tempDir' => WORK, 'controllersDir' => MODULE . '/controllers'];
        }
    }

    class Config
    {
        public static function getInstance()
        {
            return new self();
        }

        public function setRevisionContext($context)
        {
            verify(!empty($context['username']));
        }

        public function object()
        {
            $config = new \SimpleXMLElement('<opnsense><system/></opnsense>');
            $all = 'page-mullvadrotator-read,page-mullvadrotator-config,page-mullvadrotator-operate,page-filter-api,page-filter-snat-api,page-system-firmware-manualupdate,page-wireguard-config,page-system-gateways';
            $uid = 2000;
            foreach ([
                'read' => 'page-mullvadrotator-read',
                'operate' => 'page-mullvadrotator-operate',
                'reader-operate' => 'page-mullvadrotator-read,page-mullvadrotator-operate',
                'reader-config' => 'page-mullvadrotator-read,page-mullvadrotator-config',
                'config' => 'page-mullvadrotator-config',
                'firewall' => 'page-filter-api',
                'filteronly' => 'page-mullvadrotator-config,page-filter-api',
                'guard' => 'page-mullvadrotator-config,page-filter-api,page-filter-snat-api',
                'firmware' => 'page-system-firmware-manualupdate',
                'installer' => 'page-mullvadrotator-config,page-system-firmware-manualupdate',
                'readonly' => $all . ',user-config-readonly',
                'all' => $all,
                'none' => ''
            ] as $name => $privs) {
                $user = $config->system->addChild('user');
                $user->name = $name;
                $user->uid = $uid++;
                $user->priv = $privs;
            }
            return $config;
        }
    }

    class Syslog
    {
        public function error($message)
        {
        }

        public function notice($message)
        {
        }
    }

    class Backend
    {
        public static $action = null;
        public static $path = null;

        public function configdpRun($command, $params, $safe, $timeout)
        {
            verify($command === 'mullvadrotator request' && $safe === false && $timeout === 45);
            verify(count($params) === 1 && preg_match('/^[a-f0-9]{32}$/D', $params[0]));
            self::$path = '/tmp/mvr-' . $params[0] . '.req';
            verify((fileperms(self::$path) & 0777) === 0600);
            $payload = json_decode(file_get_contents(self::$path), true, 16, JSON_THROW_ON_ERROR);
            self::$action = $payload['action'];
            return '{"ok":true,"quantum_installable":true}';
        }
    }
}

namespace {
    use OPNsense\Core\Backend;
    use OPNsense\Mvc\Router;

    if (PHP_SAPI !== 'cli' || $argc !== 3 || !getenv('OPNSENSE_CORE') || !is_dir($argv[2])) {
        exit(2);
    }
    define('WORK', $argv[2]);
    define('MODULE', __DIR__ . '/../src/opnsense/mvc/app');
    define('CORE', getenv('OPNSENSE_CORE') . '/src/opnsense/mvc/app');
    const ID = '00000000-1111-4222-8333-000000000001';
    const GETS = ['index', 'catalog', 'history', 'job', 'dashboard'];
    const ROUTES = [
        'read' => ['status', ['index', 'catalog', 'history', 'job', 'audit', 'preview', 'dashboard']],
        'config' => [
            'settings', ['save', 'activate', 'pause', 'resume', 'remove', 'release', 'baseline', 'clear', 'record', 'notifytest', 'guard', 'installhelper']
        ],
        'operate' => ['service', ['rotate', 'manual', 'reassign', 'restore', 'check', 'measure', 'refresh']]
    ];

    function verify($ok)
    {
        if (!$ok) {
            throw new RuntimeException('Request assertion failed ' . json_encode($GLOBALS['test_case'] ?? []));
        }
    }

    spl_autoload_register(function ($class) {
        $path = '/' . str_replace('\\', '/', $class) . '.php';
        foreach ([MODULE . '/controllers', CORE . '/controllers', CORE . '/models', CORE . '/library'] as $dir) {
            if (is_file($dir . $path)) {
                require_once $dir . $path;
                return;
            }
        }
    });
    $acl = new OPNsense\Core\ACL\ACL(MODULE . '/models/OPNsense/MullvadRotator');
    $firewall = new OPNsense\Core\ACL\ACL(CORE . '/models/OPNsense/Firewall');
    $system = new OPNsense\Core\ACL\ACL(CORE . '/models/OPNsense/Core');
    $wireguard = new OPNsense\Core\ACL\ACL(CORE . '/models/OPNsense/Wireguard');
    // Use the official XML reader to populate a private cache, the same data
    // structure read by the native ACL constructor in a deployed system.
    $fp = fopen(WORK . '/opnsense_acl_cache.json', 'xb');
    fwrite($fp, json_encode($acl->get() + $firewall->get() + $system->get() + $wireguard->get(), JSON_THROW_ON_ERROR));
    fclose($fp);
    session_save_path(WORK);

    function checkRoute($role, $path, $method, $expect, $csrf = 'valid', $payload = [])
    {
        $GLOBALS['test_case'] = [$role, $path, $method, $expect, $csrf];
        $uri = '/api/mullvadrotator/' . $path;
        $_SERVER['REQUEST_METHOD'] = $method;
        $_SERVER['REQUEST_URI'] = $uri;
        $_SERVER['REMOTE_ADDR'] = '127.0.0.1';
        $_SERVER['CONTENT_TYPE'] = 'application/x-www-form-urlencoded';
        $_POST = $payload;
        session_start();
        $_SESSION = ['$PHALCON/CSRF/KEY$' => 'formKey', '$PHALCON/CSRF$' => 'token'];
        if ($role !== 'anonymous') {
            $_SESSION['Username'] = $role;
        }
        if ($role === 'expired') {
            $_SESSION['last_access'] = 1;
        }
        unset($_SERVER['HTTP_AUTHORIZATION']);
        if ($csrf === 'external' || $csrf === 'invalid_external') {
            $value = $csrf === 'external' ? 'fixture' : 'invalid';
            $_SERVER['HTTP_AUTHORIZATION'] = 'Basic ' . base64_encode($role . ':' . $value);
            $_SESSION = [];
        }
        $_SERVER['HTTP_X_CSRFTOKEN'] = $csrf === 'valid' ? 'token' : '';
        if ($csrf === 'invalid') {
            $_SERVER['HTTP_X_CSRFTOKEN'] = 'invalid';
        }
        Backend::$path = Backend::$action = null;
        ob_start();
        try {
            $response = (new Router('/api/', 'Api'))->routeRequest($uri);
            $out = ob_get_contents();
            if (is_int($expect)) {
                verify($response->getStatusCode() === $expect);
                verify(Backend::$action === null);
            } else {
                $decoded = json_decode($out, true, 16, JSON_THROW_ON_ERROR);
                verify($response->getHeaders()->get('Cache-Control') === 'no-store' ||
                    in_array($expect, ['post_required', 'get_required'], true));
                if (!empty($decoded['ok'])) {
                    verify(Backend::$action === $expect);
                    if (in_array($expect, ['index', 'dashboard'], true)) {
                        $operate = in_array($role, ['all', 'reader-operate'], true);
                        verify($decoded['can_operate'] === $operate);
                        foreach ($expect === 'index' ? ROUTES['operate'][1] : ['rotate', 'check'] as $action) {
                            verify($decoded['permissions'][$action] === $operate);
                        }
                    }
                    if ($expect === 'index') {
                        foreach (array_merge(ROUTES['config'][1], ['gateway', 'tunnel']) as $action) {
                            $extra = in_array($action, ['gateway', 'tunnel', 'guard', 'installhelper'], true);
                            verify($decoded['permissions'][$action] === ($role === 'all' || (!$extra && $role === 'reader-config')));
                        }
                        verify($decoded['quantum_installable'] === ($role === 'all'));
                        verify($decoded['quantum_verifiable'] === ($role === 'all'));
                    }
                    verify(!file_exists(Backend::$path));
                } else {
                    verify(Backend::$action === null && $decoded['error'] === $expect);
                }
            }
        } catch (OPNsense\Base\UserException $e) {
            verify($expect === 'readonly' && str_contains($e->getMessage(), 'user-config-readonly'));
            verify(Backend::$action === null);
        } catch (OPNsense\Mvc\Exceptions\DispatchException $e) {
            verify($expect === 'no_route' && Backend::$action === null);
        } finally {
            ob_end_clean();
            if (session_status() === PHP_SESSION_ACTIVE) {
                session_write_close();
            }
        }
    }

    foreach (ROUTES as $role => [$controller, $actions]) {
        if ($argv[1] === 'routes') {
            $class = 'OPNsense\\MullvadRotator\\Api\\' . ucfirst($controller) . 'Controller';
            foreach (get_class_methods($class) as $method) {
                if (str_ends_with($method, 'Action')) {
                    verify(in_array(substr($method, 0, -6), $actions, true));
                }
            }
        }
        foreach ($actions as $action) {
            $account = ['guard' => 'guard', 'installhelper' => 'installer'][$action] ?? $role;
            $method = in_array($action, GETS, true) ? 'GET' : 'POST';
            $path = "$controller/$action" . (in_array($action, ['job', 'history'], true) ? '/' . ID : '');
            switch ($argv[1]) {
                case 'acl':
                    checkRoute($account, $path, $method, 401, 'invalid_external');
                    checkRoute('anonymous', $path, $method, 401);
                    checkRoute('expired', $path, $method, 401);
                    foreach (['none', 'read', 'operate', 'config', 'firewall', 'guard', 'filteronly', 'firmware', 'installer', 'all'] as $other) {
                        $allowed = $other === 'all' || $other === $account
                            || ($account === 'config' && in_array($other, ['filteronly', 'guard', 'installer'], true));
                        $expected = $allowed ? $action : 403;
                        checkRoute($other, $path, $method, $expected);
                        checkRoute($other, $path, $method, $expected, 'external');
                    }
                    break;
                case 'csrf':
                    if ($method === 'POST') {
                        checkRoute($account, $path, $method, 403, '');
                        checkRoute($account, $path, $method, 403, 'invalid');
                        checkRoute($account, $path, $method, $action);
                    }
                    break;
                case 'routes':
                    foreach (['GET', 'POST', 'DELETE', 'PUT', 'PATCH'] as $verb) {
                        $expect = $method === 'GET' ? 'get_required' : 'post_required';
                        checkRoute($account, $path, $verb, $method === $verb ? $action : $expect);
                    }
                    break;
                case 'readonly':
                    checkRoute('readonly', $path, $method, $role === 'read' ? $action : 'readonly');
                    break;
                case 'permissions':
                case 'input':
                    break;
                default:
                    exit(3);
            }
        }
    }
    if ($argv[1] === 'routes') {
        checkRoute('all', 'status/dashboard', 'GET', 'dashboard');
        checkRoute('read', 'status/rotate', 'POST', 'no_route');
        checkRoute('read', 'status/job', 'GET', 'no_route');
        checkRoute('operate', 'service/save', 'POST', 'no_route');
    }
    if ($argv[1] === 'permissions') {
        foreach (['reader-operate', 'reader-config'] as $role) {
            checkRoute($role, 'status/index', 'GET', 'index');
            checkRoute($role, 'status/dashboard', 'GET', 'dashboard');
            checkRoute($role, 'settings/guard', 'POST', 403);
            checkRoute($role, 'settings/installhelper', 'POST', 403);
            checkRoute($role, 'settings/save', 'POST', $role === 'reader-config' ? 'save' : 403);
            checkRoute($role, 'service/rotate', 'POST', $role === 'reader-operate' ? 'rotate' : 403);
        }
    }
    if ($argv[1] === 'input') {
        checkRoute('read', 'status/job/7', 'GET', 'invalid_id');
        checkRoute('read', 'status/history/xxxxxxxx', 'GET', 'invalid_id');
        checkRoute('config', 'settings/save', 'POST', 'invalid_request', 'valid', ['name' => str_repeat('x', 65536)]);
        $uppercase = strtoupper(str_replace('1111', 'abcd', ID));
        foreach (['7', ID . "\n", [ID], 'bad', ';false', '../tmp', $uppercase] as $id) {
            checkRoute('operate', 'service/rotate', 'POST', 'invalid_id', 'valid', ['id' => $id]);
        }
        checkRoute('config', 'settings/save', 'POST', 'save', 'valid', ['id' => ID, 'action' => 'rotate']);
    }
    echo 'OK';
}
