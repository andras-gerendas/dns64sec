/**
 * @file EpollHandler.h
 * @author Andras Attila Gerendas
 * @brief Handler for epoll polling
 * @version 0.1
 * @date 2026-12-07
 *
 * @copyright Copyright (c) 2026
 *
 */

#ifndef DNS64SEC_EPOLL_HANDLER_H
#define DNS64SEC_EPOLL_HANDLER_H

#include "SocketContext.h"

#include <array>
#include <list>
#include <memory>
#include <stdint.h>
#include <unistd.h>
#include <sys/epoll.h>
#include <unordered_map>

class EpollHandler {
    public:
        /**
         * @brief The amount of events to wait before iterating through them (or timeout)
         *
         */
        static constexpr uint16_t EPOLL_MAX_EVENTS = 1000U;

    private:
        std::unordered_map<Task*, std::unique_ptr<Task>> socket_map;
        std::array<struct epoll_event, EPOLL_MAX_EVENTS> events{};
        int epoll_socket_fd{-1};

    public:
        EpollHandler() = default;

        auto init() -> bool;

        auto addTask(std::unique_ptr<Task> task) -> bool;

        auto addSocket(SocketContext *new_socket) -> bool;

        auto getTaskObject(Task *task) -> std::unique_ptr<Task> {
            return std::move(socket_map.extract(task).mapped());
        }

        auto getEvent(int item) -> struct epoll_event* {
            return &events[item];
        }

        auto getEventContext(int item) -> SocketContext* {
            return static_cast<SocketContext *>(events[item].data.ptr);
        }

        auto isTaskInQueue(Task *task) {
            return socket_map.find(task) != socket_map.end();
        }

        auto removeSocket(SocketContext *old_socket) -> bool;

        auto setEvents(SocketContext *context, uint32_t events) -> bool;

        auto wait(uint16_t timeout) -> int;

        ~EpollHandler() {
            if (epoll_socket_fd != -1) {
                close(epoll_socket_fd);
            }
        }
};

#endif // DNS64SEC_EPOLL_HANDLER_H