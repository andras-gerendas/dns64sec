/**
 * @file SocketContext.h
 * @author Andras Attila Gerendas
 * @brief Epoll context for sockets
 * @version 0.1
 * @date 2026-12-11
 *
 * @copyright Copyright (c) 2026
 *
 */

#ifndef DNS64SEC_SOCKET_CONTEXT_H
#define DNS64SEC_SOCKET_CONTEXT_H

#include "SocketProtocol.h"

class Task;

struct SocketContext {
    int fd{-1};
    SocketProtocol protocol{SocketProtocol::UDP};
    bool is_primary{false};
    Task *task{nullptr};

    SocketContext() = default;
    SocketContext(int fd) : fd(fd) {}
    SocketContext(int fd, SocketProtocol protocol, bool is_primary, Task *task) :
        fd(fd), protocol(protocol), is_primary(is_primary), task(task) {}

    auto setEvents(uint32_t events) -> bool;
};

#endif // DNS64SEC_SOCKET_CONTEXT_H