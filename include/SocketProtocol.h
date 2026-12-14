/**
 * @file SocketProtocol.h
 * @author Andras Attila Gerendas
 * @brief Socket protocol type
 * @version 0.1
 * @date 2026-12-12
 *
 * @copyright Copyright (c) 2026
 *
 */

#ifndef DNS64SEC_SOCKET_PROTOCOL_H
#define DNS64SEC_SOCKET_PROTOCOL_H

#include <cstdint>

enum class SocketProtocol : uint8_t {
    UDP,
    TCP
};

#endif // DNS64SEC_SOCKET_PROTOCOL_H