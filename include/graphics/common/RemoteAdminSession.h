#pragma once

#include "mesh-pb-constants.h"
#include <array>
#include <cstddef>
#include <cstdint>

class RemoteAdminSession
{
  public:
    static constexpr uint32_t kValidityMs = 280 * 1000;
    static constexpr size_t kMaxNodes = 8;

    void update(uint32_t nodeId, const meshtastic_AdminMessage &response, uint32_t nowMs);
    bool attach(uint32_t nodeId, meshtastic_AdminMessage &request, uint32_t nowMs) const;
    bool isValid(uint32_t nodeId, uint32_t nowMs) const;
    uint32_t remainingMs(uint32_t nodeId, uint32_t nowMs) const;
    void clear();

  private:
    struct Entry {
        uint32_t nodeId = 0;
        uint32_t storedMs = 0;
        std::array<uint8_t, 8> passkey{};
    };

    size_t findNode(uint32_t nodeId) const;

    std::array<Entry, kMaxNodes> entries_{};
    size_t size_ = 0;
};
