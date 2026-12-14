/**
 * @file EpollHandler.cc
 * @author Andras Attila Gerendas
 * @brief Handler for epoll polling
 * @version 0.1
 * @date 2026-12-07
 *
 * @copyright Copyright (c) 2026
 *
 */

#include "EpollHandler.h"

#include "Task.h"

#include <sys/epoll.h>

auto EpollHandler::init() -> bool {
    epoll_socket_fd = epoll_create1(EPOLL_CLOEXEC);

    return epoll_socket_fd != -1;
}

auto EpollHandler::addTask(std::unique_ptr<Task> task) -> bool {
    task->setEpollHandler(this);

    auto taskPointer = task.get();
    auto receiverContext = task->getReceiverContext();

    if (receiverContext->protocol == SocketProtocol::TCP) {
        if (!addSocket(receiverContext)) {
            syslog(LOG_ERR, "Could not add socket to epoll_ctl: %s", strerror(errno));

            return false;
        }

        syslog(LOG_DEBUG, "Added a new primary socket identifier to the epoll queue: %d", receiverContext->fd);
    }

    socket_map[taskPointer] = std::move(task);

    auto queryContext = taskPointer->getQueryContext();

    if (queryContext->fd != -1) {

        queryContext->task = taskPointer;

        if (!addSocket(queryContext)) {
            syslog(LOG_ERR, "Could not add socket to epoll_ctl: %s", strerror(errno));

            return false;
        }

        syslog(LOG_DEBUG, "Added a new secondary socket identifier to the epoll queue: %d", queryContext->fd);
    }

    return true;
}

auto EpollHandler::addSocket(SocketContext *new_socket) -> bool {
    struct epoll_event event {};

    event.events = EPOLLIN;
    event.data.ptr = new_socket;

    if (epoll_ctl(epoll_socket_fd, EPOLL_CTL_ADD, new_socket->fd, &event) == -1) {
        return false;
    }

    return true;
}

auto EpollHandler::removeSocket(SocketContext *old_socket) -> bool {
    if (old_socket->fd == -1) {
        return true;
    }

    if (!old_socket->is_primary || (old_socket->is_primary && old_socket->protocol == SocketProtocol::TCP)) {
        if (epoll_ctl(epoll_socket_fd, EPOLL_CTL_DEL, old_socket->fd, nullptr) == -1) {
            return false;
        }

        syslog(LOG_DEBUG, "Removed socket identifier from the epoll queue: %d", old_socket->fd);
        close(old_socket->fd);
    }

    if (old_socket->is_primary) {
        Task *task = old_socket->task;
        socket_map.erase(task);
    } else {
        old_socket->fd = -1;
    }

    return true;
}

auto EpollHandler::setEvents(SocketContext *context, uint32_t events) -> bool {
    epoll_event event{};
    event.events = events;
    event.data.ptr = context;

    if (epoll_ctl(epoll_socket_fd, EPOLL_CTL_MOD, context->fd, &event) == -1) {
        return false;
    }

    return true;
}

auto EpollHandler::wait(uint16_t timeout) -> int {
    return epoll_wait(epoll_socket_fd, events.begin(), EPOLL_MAX_EVENTS, timeout);
}