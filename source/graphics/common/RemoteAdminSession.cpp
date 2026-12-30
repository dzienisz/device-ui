#include "graphics/common/RemoteAdminSession.h"

#include <algorithm>

size_t RemoteAdminSession::findNode(uint32_t nodeId) const
{
    for (size_t i = 0; i < size_; ++i) {
        if (entries_[i].nodeId == nodeId) {
            return i;
        }
    }
    return size_;
}

void RemoteAdminSession::update(uint32_t nodeId, const meshtastic_AdminMessage &response, uint32_t nowMs)
{
    if (response.session_passkey.size != entries_[0].passkey.size()) {
        return;
    }

    const size_t existing = findNode(nodeId);
    uint32_t storedMs = nowMs;
    if (existing < size_) {
        const Entry &oldEntry = entries_[existing];
        const bool sameKey = std::equal(oldEntry.passkey.begin(), oldEntry.passkey.end(), response.session_passkey.bytes);
        if (sameKey && static_cast<uint32_t>(nowMs - oldEntry.storedMs) < kValidityMs) {
            storedMs = oldEntry.storedMs;
        }
        for (size_t i = existing + 1; i < size_; ++i) {
            entries_[i - 1] = entries_[i];
        }
        --size_;
    } else if (size_ == kMaxNodes) {
        for (size_t i = 1; i < size_; ++i) {
            entries_[i - 1] = entries_[i];
        }
        --size_;
    }

    Entry &entry = entries_[size_++];
    entry.nodeId = nodeId;
    entry.storedMs = storedMs;
    std::copy_n(response.session_passkey.bytes, entry.passkey.size(), entry.passkey.begin());
}

bool RemoteAdminSession::attach(uint32_t nodeId, meshtastic_AdminMessage &request, uint32_t nowMs) const
{
    const size_t index = findNode(nodeId);
    if (index == size_ || !isValid(nodeId, nowMs)) {
        return false;
    }

    request.session_passkey.size = static_cast<pb_size_t>(entries_[index].passkey.size());
    std::copy(entries_[index].passkey.begin(), entries_[index].passkey.end(), request.session_passkey.bytes);
    return true;
}

bool RemoteAdminSession::isValid(uint32_t nodeId, uint32_t nowMs) const
{
    return remainingMs(nodeId, nowMs) != 0;
}

uint32_t RemoteAdminSession::remainingMs(uint32_t nodeId, uint32_t nowMs) const
{
    const size_t index = findNode(nodeId);
    if (index == size_) {
        return 0;
    }

    const uint32_t elapsed = static_cast<uint32_t>(nowMs - entries_[index].storedMs);
    return elapsed < kValidityMs ? kValidityMs - elapsed : 0;
}

void RemoteAdminSession::clear()
{
    entries_.fill(Entry{});
    size_ = 0;
}
