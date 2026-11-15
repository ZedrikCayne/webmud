#include <stdio.h>

#include <stdlib.h>
#include <unistd.h>
#include <openssl/ssl.h>
#include <sys/socket.h>
#include <signal.h>
#include <pthread.h>

#include <crankshaft/logger.h>
#include <crankshaft/commandline.h>
#include <crankshaft/server.h>
#include <crankshaft/tempbuff.h>
#include <crankshaft/test.h>
#include <crankshaft/html.h>
#include <crankshaft/googleservices.h>
#include <crankshaft/mime.h>
#include <crankshaft/jwt.h>
#include <crankshaft/json.h>
#include <crankshaft/storage.h>
#include <crankshaft/jwtkeychain.h>
#include <crankshaft/ssl.h>
#include <crankshaft/hashtable.h>

#include <crankshaft/websocket.h>
#include <crankshaft/socket.h>
#include <crankshaft/mutex.h>

#include "webmud.h"

int acceptSocket = 0;

static bool autoLogin = false;
static bool onlyFails = false;
static char defaultServerName[] = "webmud";
static bool suppressErrors = false;
static bool wantHelp = false;
static bool noWarn = false;
static bool quiet = false;
static bool info = false;
static bool verbose = false;
static bool trace = false;
static bool runAsDaemon = false;
static int portNum = 8080;
static char *serverName = defaultServerName;
static char *logFile = NULL;
static char defaultFileServingDir[] = "./root";
static char *fileServingDir = defaultFileServingDir;
static char defaultFileServingFile[] = "index.html";
static char *fileServingFile = defaultFileServingFile;
static char *certFile = NULL;
static char *keyFile = NULL;
static char *selfSignHostname = NULL;
static int cacheTimeInSeconds = 0;
static char *logAccess = NULL;
static bool allowNonRoutable = false;
static char defaultEmailForAdmin[] = "zedrikcayne@gmail.com";
static char *adminEmail = defaultEmailForAdmin;

CS_ARG_DEF(allowNonRoutable, CS_ARG_CMP("--allow-non-routable"),"Allows non-routable addresses (Resolves to 10.x.x.x or 192.168.x.x for example)" );
CS_ARG_DEF(autoLogin, CS_ARG_CMP("-a","--auto-login"),"Turns off google logins.");
CS_ARG_DEF(logAccess, CS_ARG_CMP("--log-access"),"Turns on access logs.");
CS_ARG_DEF(wantHelp,CS_ARG_CMP("-?","-help","--help"),"Prints this help");
CS_ARG_DEF(onlyFails,CS_ARG_CMP("--only-fails"), "Only print fails during unit testing.");
CS_ARG_DEF(noWarn,CS_ARG_CMP("-w","--no-warn"),"No warning logs.");
CS_ARG_DEF(quiet,CS_ARG_CMP("-q","--quiet"),"Quiet logs (Warnings, errors and 'loud logs' only.)");
CS_ARG_DEF(info,CS_ARG_CMP("-i","--info"),"Info logs.");
CS_ARG_DEF(verbose,CS_ARG_CMP("-v", "--verbose"),"Verbose logs");
CS_ARG_DEF(trace,CS_ARG_CMP("-t", "--trace"),"Trace logs");
CS_ARG_DEF(suppressErrors,CS_ARG_CMP("--suppress-errors"),"Supress error logs (useful during --test)");
CS_ARG_DEF(portNum,CS_ARG_CMP("-p", "--port"),"Port Number");
CS_ARG_DEF(serverName,CS_ARG_CMP("-n","--name"),"Name of server");
CS_ARG_DEF(cacheTimeInSeconds, CS_ARG_CMP("--cache"),"Cache time of default file server (0 is no cache)");
CS_ARG_DEF(runAsDaemon,CS_ARG_CMP("-d","--daemon"),"Run as daemon");
CS_ARG_DEF(logFile,CS_ARG_CMP("-l","--log"),"Log to file");
CS_ARG_DEF(fileServingFile,CS_ARG_CMP("-f","--default-file"), "Default file when using GET on a directory.");
CS_ARG_DEF(fileServingDir,CS_ARG_CMP("--dir","--default-directory"), "Default directory for default file server.");
CS_ARG_DEF(keyFile,CS_ARG_CMP("-k","--key"), "pemfile for ssl private key.");
CS_ARG_DEF(certFile,CS_ARG_CMP("-c","--certificate"), "pemfile for certificate");
CS_ARG_DEF(selfSignHostname,CS_ARG_CMP("--self-sign"), "create a self signed certificate for provided host");

const struct CS_ArgElement myArgs[] = {
      CS_ARG_ELEMENT(wantHelp,CS_BOOL_ARG),
      CS_ARG_ELEMENT(autoLogin,CS_BOOL_ARG),
      CS_ARG_ELEMENT(logAccess,CS_STRING_ARG),
      CS_ARG_ELEMENT(onlyFails,CS_BOOL_ARG),
      CS_ARG_ELEMENT(noWarn,CS_BOOL_ARG),
      CS_ARG_ELEMENT(quiet,CS_BOOL_ARG),
      CS_ARG_ELEMENT(info,CS_BOOL_ARG),
      CS_ARG_ELEMENT(verbose,CS_BOOL_ARG),
      CS_ARG_ELEMENT(trace,CS_BOOL_ARG),
      CS_ARG_ELEMENT(suppressErrors,CS_BOOL_ARG),
      CS_ARG_ELEMENT(portNum,CS_INT_ARG),
      CS_ARG_ELEMENT(serverName,CS_STRING_ARG),
      CS_ARG_ELEMENT(runAsDaemon,CS_BOOL_ARG),
      CS_ARG_ELEMENT(logFile,CS_STRING_ARG),
      CS_ARG_ELEMENT(fileServingFile,CS_STRING_ARG),
      CS_ARG_ELEMENT(fileServingDir,CS_STRING_ARG),
      CS_ARG_ELEMENT(cacheTimeInSeconds,CS_INT_ARG),
      CS_ARG_ELEMENT(keyFile,CS_STRING_ARG),
      CS_ARG_ELEMENT(certFile,CS_STRING_ARG),
      CS_ARG_ELEMENT(selfSignHostname,CS_STRING_ARG),
      CS_ARG_ELEMENT(allowNonRoutable,CS_BOOL_ARG),
};

struct CS_ArgTable myCS_ArgTable = { sizeof(myArgs)/sizeof(CS_ArgElement), 0, NULL, myArgs };

void PrintHelp() {
    CS_argsPrint(&myCS_ArgTable);
}

void PrintHeader() {
    //      12345678901234567890123456789012345678901234567890123456789012345678901234567890
    printf("webmud, built around:\n");
    printf("crankshaft, around which the world turns.        \\\n");
    printf("                              ==     ==    ==     \\\n");
    printf("                             /  \\   /  \\  /  \\     \\\n");
    printf(" =========================   |  |   |  |  |   ======\\===\n");
    printf("                          \\  /  \\  /   \\  /          \\\n");
    printf("                           ==    ==     ==            \\\n");
    printf("                                                       \\\n");
    printf("\n");
}

static bool GotInterrupt = false;
static bool GotHup = false;

static void pipeHandler(int sig) {
    signal(sig, SIG_IGN);
    signal(SIGPIPE, pipeHandler);
}

static void terminateHandler(int sig) {
    signal(sig, SIG_IGN);
    GotInterrupt = true;
    signal(SIGTERM, terminateHandler);
}

static void interruptHandler(int sig) {
    signal(sig, SIG_IGN);
    GotInterrupt = true;
    signal(SIGINT, interruptHandler);
}

static void hupHandler(int sig) {
    signal(sig, SIG_IGN);
    GotHup = true;
    signal(SIGHUP, hupHandler);
}

void hupOnMainThread() {
    CS_LOG_TRACE("HUP");
    GotHup = false;
}
static const struct CS_String avatars = CS_STRING("/avatars.html");
static const struct CS_String logo = CS_STRING("/logo.html");
static const struct CS_String tos = CS_STRING("/terms_of_service.html");
static const struct CS_String privacy = CS_STRING("/privacy_policy.html");
static const struct CS_String googlogin = CS_STRING("/googlelogin");
static const struct CS_String anonymous = CS_STRING("/anonymous");
static const struct CS_String logoutRoute = CS_STRING("/logout");
static const struct CS_String publicRoute = CS_STRING("/public");
static const struct CS_String gfilePrefix = CS_STRING("/googlee9");
static const struct CS_String ws = CS_STRING("/ws");
struct CS_Route serverRoutes[] = {
    { CS_HTTP_METHOD_GET,  CS_ROUTE_TYPE_EXACT,    &avatars, CS_serverFileServer},
    { CS_HTTP_METHOD_GET,  CS_ROUTE_TYPE_EXACT,    &logo, CS_serverFileServer},
    { CS_HTTP_METHOD_GET,  CS_ROUTE_TYPE_EXACT,    &tos, CS_serverFileServer},
    { CS_HTTP_METHOD_GET,  CS_ROUTE_TYPE_EXACT,    &privacy, CS_serverFileServer},
    { CS_HTTP_METHOD_GET,  CS_ROUTE_TYPE_EXACT,    &googlogin, googleLogin},
    { CS_HTTP_METHOD_POST, CS_ROUTE_TYPE_EXACT,    &googlogin, googleLogin},
    { CS_HTTP_METHOD_POST, CS_ROUTE_TYPE_PREFIX,   &anonymous, anonymousLogin},
    { CS_HTTP_METHOD_GET,  CS_ROUTE_TYPE_EXACT,    &logoutRoute, logout},
    { CS_HTTP_METHOD_HEAD, CS_ROUTE_TYPE_PREFIX,   &publicRoute, CS_serverFileServer},
    { CS_HTTP_METHOD_GET,  CS_ROUTE_TYPE_PREFIX,   &publicRoute, CS_serverFileServer},
    { CS_HTTP_METHOD_GET,  CS_ROUTE_TYPE_PREFIX,   &gfilePrefix, CS_serverFileServer},
    { CS_HTTP_METHOD_ANY,  CS_ROUTE_TYPE_FILTER,   NULL, cookieFilter},
    { CS_HTTP_METHOD_ANY,  CS_ROUTE_TYPE_PREFIX,   &ws, websocket},
    { CS_HTTP_METHOD_HEAD, CS_ROUTE_TYPE_WILDCARD, NULL, CS_serverFileServer },
    { CS_HTTP_METHOD_GET,  CS_ROUTE_TYPE_WILDCARD, NULL, CS_serverFileServer },
};

int main(int argc, char *argv[] ) {
    const char * error = CS_argsParse(argc, argv, &myCS_ArgTable);
    if( error != NULL || wantHelp ) {
        PrintHeader();
        if( error != NULL ) CS_LOG_ERROR("%s", error);
        PrintHelp();
        return -1;
    }
    int countLogMods = 0;
    if( noWarn ) ++countLogMods;
    if( quiet ) ++countLogMods;
    if( verbose ) ++countLogMods;
    if( trace ) ++countLogMods;

    if( countLogMods > 1 ) CS_LOG_WARN("More than one of trace, quiet, noWarn or verbose specified. The loudest one will rule");

    if( noWarn )  { CS_LOG_VERBOSE_BOOL=false; CS_LOG_INFO_BOOL=false; CS_LOG_QUIET_BOOL=true ; CS_LOG_TRACE_BOOL=false; CS_LOG_WARN_BOOL=false; }
    if( quiet )   { CS_LOG_VERBOSE_BOOL=false; CS_LOG_INFO_BOOL=false; CS_LOG_QUIET_BOOL=true ; CS_LOG_TRACE_BOOL=false; CS_LOG_WARN_BOOL=true;}
    if( verbose ) { CS_LOG_VERBOSE_BOOL=true ; CS_LOG_INFO_BOOL=false; CS_LOG_QUIET_BOOL=false; CS_LOG_TRACE_BOOL=false; CS_LOG_WARN_BOOL=true; }
    if( info )    { CS_LOG_VERBOSE_BOOL=true ; CS_LOG_INFO_BOOL=true ; CS_LOG_QUIET_BOOL=false; CS_LOG_TRACE_BOOL=false; CS_LOG_WARN_BOOL=true; }
    if( trace )   { CS_LOG_VERBOSE_BOOL=true ; CS_LOG_INFO_BOOL=true ; CS_LOG_QUIET_BOOL=false; CS_LOG_TRACE_BOOL=true ; CS_LOG_WARN_BOOL=true; }
    if( suppressErrors ) { CS_LOG_ERROR_BOOL = false; }

    if( logFile != NULL ) {
        if( CS_logInit( logFile ) ) {
            CS_LOG_ERROR("Logging subsystem failed to init. Bailing!");
            return -1;
        }
    }

    if( CS_tempAllocateGlobal(2*1024*1024) ) {
        CS_LOG_ERROR("Cannot init global temp space.");
        return -1;
    }
    if( CS_sslInit(keyFile,certFile,selfSignHostname) ) {
        CS_LOG_ERROR("Error initializing ssl.");
        return -1;
    }

    if( CS_GS_initWithEnvironmentVariable( "GOOGLE_JSON" ) ) {
        CS_LOG_ERROR("GOOGLE_JSON not defined in the environment. Anything depending on google services json being initialized will fail.");
        return -1;
    }

    //CS_mutexDebug(true);

    startApplication(autoLogin,allowNonRoutable, adminEmail);
    CS_LOG_INFO("Server Name: %s", serverName);
    CS_LOG_INFO("Port Number is %d", portNum);

    signal(SIGINT, interruptHandler);
    signal(SIGHUP, hupHandler);
    signal(SIGTERM, terminateHandler);
    signal(SIGPIPE, pipeHandler);

    CS_LOG_INFO("Starting web server.");
    const struct CS_Storage *keysCacheBackingStorage = CS_storageOpen( "KEY_WEB_CACHE", "file=secrets/webmud_public_key_cache.sqlite", CS_STORAGE_BACKEND_SQLITE );
    if( keysCacheBackingStorage == NULL ) {
        CS_LOG_ERROR("Failed to create the public key cache for web token verification.");
    }
    CS_jwtkeychainInit( keysCacheBackingStorage );

    struct CS_WebServer *server = CS_serverStart( portNum, certFile, keyFile, selfSignHostname, fileServingDir, fileServingFile, cacheTimeInSeconds, serverRoutes, sizeof(serverRoutes)/sizeof(serverRoutes[0]) );
    if( server != NULL ) {
        if( logAccess != NULL ) server->logAccess = CS_logfileCreate( logAccess, 5, 10000000, 24*3600 );
        CS_LOG_INFO("Server started at port %d", server->serverPort);
        while(!GotInterrupt) {
            if( GotHup ) hupOnMainThread();
            if( logAccess ) CS_logfileFlush( server->logAccess );
            DoAllKeepalives();
            sleep(1);
        }
        CS_logfileClose( server->logAccess );
        CS_serverKill(server);
    } else {
        CS_LOG_ERROR("Server failed to start...");
    }

    killApplication();

    if( logFile != NULL ) CS_logKill();
    CS_GS_kill();
    CS_sslKill();
    CS_tempFreeGlobal();
    return 0;
}
