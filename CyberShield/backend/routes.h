#ifndef CYBERSHIELD_ROUTES_H
#define CYBERSHIELD_ROUTES_H

#include <string>

namespace httplib { class Server; }

namespace CyberShield {

class ApiRouter {
public:
    static void RegisterRoutes(httplib::Server& svr, const std::string& frontend_dir);
};

} // namespace CyberShield

#endif // CYBERSHIELD_ROUTES_H
