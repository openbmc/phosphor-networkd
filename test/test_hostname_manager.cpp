// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: Copyright OpenBMC Authors

#include "hostname_manager.hpp"
#include "test_network_manager.hpp"

#include <sdbusplus/bus.hpp>
#include <sdbusplus/test/sdbus_mock.hpp>
#include <stdplus/gtest/tmp.hpp>

#include <cerrno>
#include <filesystem>
#include <fstream>
#include <string>

#include <gmock/gmock.h>
#include <gtest/gtest.h>

namespace phosphor
{
namespace network
{
namespace
{

using ::testing::_;
using ::testing::NiceMock;
using ::testing::Return;
using ::testing::StrictMock;

class MockHostnameManager : public HostnameManager
{
  public:
    using HostnameManager::HostnameManager;

    MOCK_METHOD(std::string, getBmcSerialNumber, (), (override));
    MOCK_METHOD(std::string, getMacAddress, (), (override));
    MOCK_METHOD(bool, setHostname, (const std::string&), (override));
    MOCK_METHOD(std::string, getCurrentHostname, (), (override));
};

class ExposedHostnameManager : public HostnameManager
{
  public:
    using HostnameManager::getBmcSerialNumber;
    using HostnameManager::getMacAddress;
    using HostnameManager::HostnameManager;
};

class TestHostnameManager : public stdplus::gtest::TestWithTmp
{
  protected:
    stdplus::Pinned<sdbusplus::bus_t> bus;
    TestManager manager;
    std::filesystem::path markerPath;

    TestHostnameManager() :
        bus(sdbusplus::bus::new_default()),
        manager(bus, "/xyz/openbmc_test/abc", CaseTmpDir()),
        markerPath(
            std::filesystem::path(CaseTmpDir()) / "state" / "hostname-set")
    {}
};

TEST_F(TestHostnameManager, UsesSerialNumberAndCreatesMarker)
{
    StrictMock<MockHostnameManager> hm(bus, manager, markerPath);
    EXPECT_CALL(hm, getCurrentHostname()).WillOnce(Return("romulus"));
    EXPECT_CALL(hm, getBmcSerialNumber()).WillOnce(Return("SN12345"));
    EXPECT_CALL(hm, setHostname("romulus-SN12345")).WillOnce(Return(true));

    hm.initialize();
    EXPECT_TRUE(std::filesystem::exists(markerPath));
}

TEST_F(TestHostnameManager, SkipsInitializationWhenMarkerExists)
{
    std::filesystem::create_directories(markerPath.parent_path());
    std::ofstream{markerPath};

    StrictMock<MockHostnameManager> hm(bus, manager, markerPath);
    hm.initialize();
    EXPECT_TRUE(std::filesystem::exists(markerPath));
}

TEST_F(TestHostnameManager, FallsBackToMacAddressWhenSerialEmpty)
{
    StrictMock<MockHostnameManager> hm(bus, manager, markerPath);
    EXPECT_CALL(hm, getCurrentHostname()).WillOnce(Return("romulus"));
    EXPECT_CALL(hm, getBmcSerialNumber()).WillOnce(Return(""));
    EXPECT_CALL(hm, getMacAddress()).WillOnce(Return("aa:bb:cc:dd:ee:ff"));
    EXPECT_CALL(hm, setHostname("romulus-aabbccddeeff")).WillOnce(Return(true));

    hm.initialize();
    EXPECT_TRUE(std::filesystem::exists(markerPath));
}

TEST_F(TestHostnameManager, FallsBackToMacAddressWhenSerialInvalid)
{
    StrictMock<MockHostnameManager> hm(bus, manager, markerPath);
    EXPECT_CALL(hm, getCurrentHostname()).WillOnce(Return("romulus"));
    EXPECT_CALL(hm, getBmcSerialNumber()).WillOnce(Return("bad_serial!"));
    EXPECT_CALL(hm, getMacAddress()).WillOnce(Return("00:11:22:33:44:55"));
    EXPECT_CALL(hm, setHostname("romulus-001122334455")).WillOnce(Return(true));

    hm.initialize();
    EXPECT_TRUE(std::filesystem::exists(markerPath));
}

TEST_F(TestHostnameManager, DoesNotCreateMarkerWhenNoIdentifierAvailable)
{
    StrictMock<MockHostnameManager> hm(bus, manager, markerPath);
    EXPECT_CALL(hm, getCurrentHostname()).WillOnce(Return("romulus"));
    EXPECT_CALL(hm, getBmcSerialNumber()).WillOnce(Return(""));
    EXPECT_CALL(hm, getMacAddress()).WillOnce(Return(""));

    hm.initialize();
    EXPECT_FALSE(std::filesystem::exists(markerPath));
}

TEST_F(TestHostnameManager, DoesNotCreateMarkerWhenMacInvalid)
{
    StrictMock<MockHostnameManager> hm(bus, manager, markerPath);
    EXPECT_CALL(hm, getCurrentHostname()).WillOnce(Return("romulus"));
    EXPECT_CALL(hm, getBmcSerialNumber()).WillOnce(Return(""));
    EXPECT_CALL(hm, getMacAddress()).WillOnce(Return("invalid_mac!"));

    hm.initialize();
    EXPECT_FALSE(std::filesystem::exists(markerPath));
}

TEST_F(TestHostnameManager, DoesNotCreateMarkerWhenSetHostnameFailsAndRetries)
{
    StrictMock<MockHostnameManager> hm(bus, manager, markerPath);
    EXPECT_CALL(hm, getCurrentHostname())
        .WillOnce(Return("romulus"))
        .WillOnce(Return("romulus"));
    EXPECT_CALL(hm, getBmcSerialNumber())
        .WillOnce(Return("SN12345"))
        .WillOnce(Return("SN12345"));
    EXPECT_CALL(hm, setHostname("romulus-SN12345"))
        .WillOnce(Return(false))
        .WillOnce(Return(true));

    hm.initialize();
    EXPECT_FALSE(std::filesystem::exists(markerPath));

    hm.initialize();
    EXPECT_TRUE(std::filesystem::exists(markerPath));
}

TEST_F(TestHostnameManager, MarkHostnameSetPreventsSubsequentInitialization)
{
    HostnameManager::markHostnameSet(markerPath);
    EXPECT_TRUE(std::filesystem::exists(markerPath));

    // Repeating markHostnameSet succeeds cleanly when the marker exists.
    HostnameManager::markHostnameSet(markerPath);

    StrictMock<MockHostnameManager> hm(bus, manager, markerPath);
    hm.initialize();
}

TEST_F(TestHostnameManager, ReturnsEmptyWhenInventoryLookupFails)
{
    NiceMock<sdbusplus::SdBusMock> sdbusMock;
    ON_CALL(sdbusMock, sd_bus_message_new_method_call(_, _, _, _, _, _))
        .WillByDefault([](sd_bus*, sd_bus_message** m, const char*, const char*,
                          const char*, const char*) {
            *m = nullptr;
            return 0;
        });

    auto failWith = [](const char* errName, const char* errMsg, int rc) {
        return [errName, errMsg, rc](sd_bus*, sd_bus_message*, uint64_t,
                                     sd_bus_error* err, sd_bus_message**) {
            sd_bus_error_set_const(err, errName, errMsg);
            return rc;
        };
    };

    stdplus::Pinned<sdbusplus::bus_t> mockBus(
        sdbusplus::get_mocked_new(&sdbusMock));
    ExposedHostnameManager hm(mockBus, manager, markerPath);

    EXPECT_CALL(sdbusMock, sd_bus_call(_, _, _, _, _))
        .WillOnce(failWith("xyz.openbmc_project.Common.Error.ResourceNotFound",
                           "The resource is not found.", -ENOENT))
        .WillOnce(failWith("xyz.openbmc_project.Common.Error.ResourceNotFound",
                           "The resource is not found.", -ENOENT))
        .WillOnce(failWith("org.freedesktop.DBus.Error.Failed",
                           "Unexpected failure.", -EIO))
        .WillOnce(failWith("org.freedesktop.DBus.Error.Failed",
                           "Unexpected failure.", -EIO));

    EXPECT_EQ(hm.getBmcSerialNumber(), "");
    EXPECT_EQ(hm.getMacAddress(), "");
    EXPECT_EQ(hm.getBmcSerialNumber(), "");
    EXPECT_EQ(hm.getMacAddress(), "");
}

} // namespace
} // namespace network
} // namespace phosphor
