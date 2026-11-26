#include "database.h"
#include "routes.h"
#include <iostream>
#include <string>
#include <cstdlib>

#if __has_include(<httplib.h>)
#include <httplib.h>
#else
#include "include/httplib.h"
#endif

int main(int argc, char* argv[]) {
    int port = 8080;
    std::string host = "0.0.0.0";
    std::string frontend_dir = "../frontend";

    if (const char* env_p = std::getenv("PORT")) {
        port = std::stoi(env_p);
    }
    if (const char* env_h = std::getenv("HOST")) {
        host = env_h;
    }

    std::cout << "========================================================\n";
    std::cout << "  CYBERSHIELD\n";
    std::cout << "  Advanced Cybersecurity & Cryptography Management System\n";
    std::cout << "========================================================\n";

    // Initialize Database
    std::string conn_str = "host=localhost port=5432 dbname=cybershield_db user=postgres password=postgres";
    if (const char* env_db = std::getenv("DATABASE_URL")) {
        conn_str = env_db;
    }
    CyberShield::Database::Instance().Connect(conn_str);

    // Initialize HTTP Server
    httplib::Server svr;

    // Register REST API and static UI
    CyberShield::ApiRouter::RegisterRoutes(svr, frontend_dir);

    std::cout << "[CyberShield Server] REST API active on http://" << host << ":" << port << "\n";
    std::cout << "[CyberShield Server] Press Ctrl+C to terminate.\n";

    if (!svr.listen(host, port)) {
        std::cerr << "[Error] Failed to bind server to " << host << ":" << port << "\n";
        return 1;
    }

    return 0;
}
