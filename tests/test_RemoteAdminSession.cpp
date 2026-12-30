/*
 * RemoteAdminSession caches response passkeys by remote node for less than the
 * firmware's 300-second window. These tests guard request authentication, node
 * isolation, rollover-safe expiry, and bounded eviction.
 */
#include "doctest.h"
#include "graphics/common/RemoteAdminSession.h"

#include <cstdint>

namespace
{
meshtastic_AdminMessage responseWithKey(uint8_t seed)
{
    meshtastic_AdminMessage response{};
    response.session_passkey.size = 8;
    for (size_t i = 0; i < response.session_passkey.size; ++i) {
        response.session_passkey.bytes[i] = static_cast<uint8_t>(seed + i);
    }
    return response;
}
} // namespace

TEST_CASE("remote admin session attaches only a valid passkey for its node")
{
    RemoteAdminSession session;
    meshtastic_AdminMessage request{};

    CHECK_FALSE(session.attach(0xA, request, 1000));
    CHECK(request.session_passkey.size == 0);

    const auto response = responseWithKey(10);
    session.update(0xA, response, 1000);

    CHECK(session.attach(0xA, request, 2000));
    CHECK(request.session_passkey.size == 8);
    for (size_t i = 0; i < request.session_passkey.size; ++i) {
        CHECK(request.session_passkey.bytes[i] == 10 + i);
    }

    meshtastic_AdminMessage otherRequest{};
    CHECK_FALSE(session.attach(0xB, otherRequest, 2000));
    CHECK(otherRequest.session_passkey.size == 0);
}

TEST_CASE("remote admin session expires at its validity boundary and handles "
          "millis rollover")
{
    RemoteAdminSession session;
    const auto response = responseWithKey(20);
    constexpr uint32_t nodeId = 0xA;
    constexpr uint32_t storedMs = 1000;
    session.update(nodeId, response, storedMs);

    CHECK(session.isValid(nodeId, storedMs + RemoteAdminSession::kValidityMs - 1));
    CHECK_FALSE(session.isValid(nodeId, storedMs + RemoteAdminSession::kValidityMs));

    constexpr uint32_t rolloverStoredMs = 0xFFFFFF00u;
    constexpr uint32_t rolloverNowMs = 0x00000100u;
    session.update(nodeId, response, rolloverStoredMs);
    CHECK(session.isValid(nodeId, rolloverNowMs));
}

TEST_CASE("remote admin session reports remaining validity")
{
    constexpr uint32_t nodeId = 0xA;
    RemoteAdminSession session;

    CHECK(session.remainingMs(nodeId, 0) == 0);

    constexpr uint32_t storedMs = 1000;
    session.update(nodeId, responseWithKey(20), storedMs);
    CHECK(session.remainingMs(nodeId, storedMs) == RemoteAdminSession::kValidityMs);
    CHECK(session.remainingMs(nodeId, storedMs + RemoteAdminSession::kValidityMs - 1) == 1);
    CHECK(session.remainingMs(nodeId, storedMs + RemoteAdminSession::kValidityMs) == 0);

    constexpr uint32_t rolloverStoredMs = 0xFFFFFFF0u;
    constexpr uint32_t rolloverNowMs = 0x00000010u;
    session.update(nodeId, responseWithKey(30), rolloverStoredMs);
    CHECK(session.remainingMs(nodeId, rolloverNowMs) == RemoteAdminSession::kValidityMs - 32);
}

TEST_CASE("remote admin session does not extend a repeated key's lifetime")
{
    constexpr uint32_t nodeId = 0xA;
    RemoteAdminSession session;
    session.update(nodeId, responseWithKey(10), 0);
    session.update(nodeId, responseWithKey(10), 200000);

    CHECK(session.isValid(nodeId, 279999));
    CHECK_FALSE(session.isValid(nodeId, 280000));

    RemoteAdminSession rotatedSession;
    rotatedSession.update(nodeId, responseWithKey(10), 0);
    rotatedSession.update(nodeId, responseWithKey(30), 200000);

    CHECK(rotatedSession.isValid(nodeId, 479999));
    CHECK_FALSE(rotatedSession.isValid(nodeId, 480000));
}

TEST_CASE("remote admin session ignores invalid passkeys and replaces keys "
          "with newer responses")
{
    RemoteAdminSession session;
    constexpr uint32_t nodeId = 0xA;
    session.update(nodeId, responseWithKey(30), 1000);

    meshtastic_AdminMessage emptyResponse{};
    session.update(nodeId, emptyResponse, 2000);

    meshtastic_AdminMessage shortResponse{};
    shortResponse.session_passkey.size = 4;
    shortResponse.session_passkey.bytes[0] = 90;
    session.update(nodeId, shortResponse, 3000);

    meshtastic_AdminMessage request{};
    CHECK(session.attach(nodeId, request, 4000));
    CHECK(request.session_passkey.bytes[0] == 30);
    CHECK_FALSE(session.isValid(nodeId, 1000 + RemoteAdminSession::kValidityMs));

    session.update(nodeId, responseWithKey(60), 5000);
    request = {};
    CHECK(session.attach(nodeId, request, 5000));
    CHECK(request.session_passkey.size == 8);
    CHECK(request.session_passkey.bytes[0] == 60);

    session.clear();
    request = {};
    CHECK_FALSE(session.attach(nodeId, request, 5000));
}

TEST_CASE("remote admin session evicts the oldest node when its bounded "
          "storage fills")
{
    RemoteAdminSession session;
    for (uint32_t nodeId = 1; nodeId <= RemoteAdminSession::kMaxNodes; ++nodeId) {
        session.update(nodeId, responseWithKey(static_cast<uint8_t>(nodeId)), nodeId * 10);
    }

    session.update(9, responseWithKey(90), 90);

    CHECK_FALSE(session.isValid(1, 90));
    CHECK(session.isValid(2, 90));
    CHECK(session.isValid(9, 90));
}
