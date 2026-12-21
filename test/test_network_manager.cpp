#include "test_network_manager.hpp"

#include "config_parser.hpp"

#include <linux/neighbour.h>
#include <net/if_arp.h>

#include <sdbusplus/bus.hpp>
#include <stdplus/gtest/tmp.hpp>

#include <filesystem>

#include <gtest/gtest.h>

namespace phosphor
{
namespace network
{

using ::testing::Key;
using ::testing::UnorderedElementsAre;

class TestNetworkManager : public stdplus::gtest::TestWithTmp
{
  protected:
    stdplus::Pinned<sdbusplus::bus_t> bus;
    TestManager manager;
    TestNetworkManager() :
        bus(sdbusplus::bus::new_default()),
        manager(bus, "/xyz/openbmc_test/abc", CaseTmpDir())
    {}

    void deleteVLAN(std::string_view ifname)
    {
        manager.interfaces.find(ifname)->second->vlan->delete_();
    }
};

TEST_F(TestNetworkManager, NoInterface)
{
    EXPECT_TRUE(manager.interfaces.empty());
}

TEST_F(TestNetworkManager, WithSingleInterface)
{
    manager.addInterface(
        {.type = ARPHRD_ETHER, .idx = 2, .flags = 0, .name = "igb1"});
    manager.handleAdminState("managed", 2);

    // Now create the interfaces which will call the mocked getifaddrs
    // which returns the above interface detail.
    EXPECT_THAT(manager.interfaces, UnorderedElementsAre(Key("igb1")));
}

// getifaddrs returns two interfaces.
TEST_F(TestNetworkManager, WithMultipleInterfaces)
{
    manager.addInterface(
        {.type = ARPHRD_ETHER, .idx = 1, .flags = 0, .name = "igb0"});
    manager.handleAdminState("managed", 1);
    manager.handleAdminState("unmanaged", 2);
    manager.addInterface(
        {.type = ARPHRD_ETHER, .idx = 2, .flags = 0, .name = "igb1"});

    EXPECT_THAT(manager.interfaces,
                UnorderedElementsAre(Key("igb0"), Key("igb1")));
}

TEST_F(TestNetworkManager, WithVLAN)
{
    EXPECT_THROW(manager.vlan("", 8000), std::exception);
    EXPECT_THROW(manager.vlan("", 0), std::exception);
    EXPECT_THROW(manager.vlan("eth0", 2), std::exception);

    manager.addInterface(
        {.type = ARPHRD_ETHER, .idx = 1, .flags = 0, .name = "eth0"});
    manager.handleAdminState("managed", 1);
    EXPECT_NO_THROW(manager.vlan("eth0", 2));
    EXPECT_NO_THROW(manager.vlan("eth0", 4094));
    EXPECT_THAT(
        manager.interfaces,
        UnorderedElementsAre(Key("eth0"), Key("eth0.2"), Key("eth0.4094")));
    auto netdev1 = config::pathForIntfDev(CaseTmpDir(), "eth0.2");
    auto netdev2 = config::pathForIntfDev(CaseTmpDir(), "eth0.4094");
    EXPECT_TRUE(std::filesystem::is_regular_file(netdev1));
    EXPECT_TRUE(std::filesystem::is_regular_file(netdev2));

    deleteVLAN("eth0.2");
    EXPECT_THAT(manager.interfaces,
                UnorderedElementsAre(Key("eth0"), Key("eth0.4094")));
    EXPECT_FALSE(std::filesystem::is_regular_file(netdev1));
    EXPECT_TRUE(std::filesystem::is_regular_file(netdev2));
}

TEST_F(TestNetworkManager, RenameCollisionClearsStaleIdx)
{
    manager.handleAdminState("managed", 1);
    manager.addInterface(
        {.type = ARPHRD_ETHER, .idx = 1, .flags = 0, .name = "eth0"});
    manager.handleAdminState("managed", 2);
    manager.addInterface(
        {.type = ARPHRD_ETHER, .idx = 2, .flags = 0, .name = "eth1"});

    // Rename idx 2 onto the name currently owned by idx 1.
    manager.addInterface(
        {.type = ARPHRD_ETHER, .idx = 2, .flags = 0, .name = "eth0"});

    EXPECT_THAT(manager.interfaces, UnorderedElementsAre(Key("eth0")));
    EXPECT_THAT(manager.interfacesByIdx, UnorderedElementsAre(Key(2u)));
    EXPECT_EQ(manager.interfacesByIdx.at(2u),
              manager.interfaces.at("eth0").get());

    // Subsequent operations on evicted idx 1 must not dereference freed memory.
    manager.addDefGw(1, stdplus::In4Addr{192, 168, 1, 1});
    manager.removeNeighbor({.ifidx = 1,
                            .state = NUD_PERMANENT,
                            .addr = stdplus::In4Addr{192, 168, 1, 2},
                            .mac = std::nullopt});
    manager.addInterface(
        {.type = ARPHRD_ETHER, .idx = 1, .flags = 0, .name = "eth2"});
    EXPECT_THAT(manager.interfaces,
                UnorderedElementsAre(Key("eth0"), Key("eth2")));
    EXPECT_THAT(manager.interfacesByIdx,
                UnorderedElementsAre(Key(1u), Key(2u)));
}

TEST_F(TestNetworkManager, NameCollisionReplacesExistingIdx)
{
    manager.handleAdminState("managed", 1);
    manager.addInterface(
        {.type = ARPHRD_ETHER, .idx = 1, .flags = 0, .name = "eth0"});
    manager.handleAdminState("managed", 2);
    manager.addInterface(
        {.type = ARPHRD_ETHER, .idx = 2, .flags = 0, .name = "eth0"});

    EXPECT_THAT(manager.interfaces, UnorderedElementsAre(Key("eth0")));
    EXPECT_THAT(manager.interfacesByIdx, UnorderedElementsAre(Key(2u)));
    EXPECT_EQ(manager.interfacesByIdx.at(2u),
              manager.interfaces.at("eth0").get());
}

TEST_F(TestNetworkManager, PendingVlanAdoptedAndDeleted)
{
    manager.handleAdminState("managed", 1);
    manager.addInterface(
        {.type = ARPHRD_ETHER, .idx = 1, .flags = 0, .name = "eth0"});
    EXPECT_NO_THROW(manager.vlan("eth0", 2));
    EXPECT_FALSE(manager.interfacesByIdx.contains(3u));

    manager.handleAdminState("managed", 3);
    manager.addInterface(
        {.type = ARPHRD_ETHER,
         .idx = 3,
         .flags = 0,
         .name = "eth0.2",
         .parent_idx = 1,
         .vlan_id = 2});
    ASSERT_TRUE(manager.interfacesByIdx.contains(3u));
    EXPECT_EQ(manager.interfacesByIdx.at(3u),
              manager.interfaces.at("eth0.2").get());

    deleteVLAN("eth0.2");
    EXPECT_FALSE(manager.interfaces.contains("eth0.2"));
    EXPECT_FALSE(manager.interfacesByIdx.contains(3u));
}

TEST_F(TestNetworkManager, RemoveInterfaceMismatchedIdxKeepsOwner)
{
    manager.handleAdminState("managed", 1);
    manager.addInterface(
        {.type = ARPHRD_ETHER, .idx = 1, .flags = 0, .name = "eth0"});

    manager.removeInterface(
        {.type = ARPHRD_ETHER, .idx = 99, .flags = 0, .name = "eth0"});

    EXPECT_THAT(manager.interfaces, UnorderedElementsAre(Key("eth0")));
    EXPECT_THAT(manager.interfacesByIdx, UnorderedElementsAre(Key(1u)));
    manager.addDefGw(1, stdplus::In4Addr{192, 168, 1, 1});
}

TEST_F(TestNetworkManager, RemoveInterfaceByIdxWithMismatchedOrMissingName)
{
    manager.handleAdminState("managed", 1);
    manager.addInterface(
        {.type = ARPHRD_ETHER, .idx = 1, .flags = 0, .name = "eth0"});
    manager.handleAdminState("managed", 2);
    manager.addInterface(
        {.type = ARPHRD_ETHER, .idx = 2, .flags = 0, .name = "eth1"});

    manager.removeInterface(
        {.type = ARPHRD_ETHER, .idx = 1, .flags = 0, .name = "bogus"});
    EXPECT_THAT(manager.interfaces, UnorderedElementsAre(Key("eth1")));
    EXPECT_THAT(manager.interfacesByIdx, UnorderedElementsAre(Key(2u)));

    manager.removeInterface({.type = ARPHRD_ETHER, .idx = 2, .flags = 0});
    EXPECT_TRUE(manager.interfaces.empty());
    EXPECT_TRUE(manager.interfacesByIdx.empty());
}

TEST_F(TestNetworkManager, IgnoreZeroIdx)
{
    manager.handleAdminState("managed", 0);
    manager.addInterface(
        {.type = ARPHRD_ETHER, .idx = 0, .flags = 0, .name = "eth0"});
    EXPECT_TRUE(manager.interfaces.empty());
    EXPECT_TRUE(manager.interfacesByIdx.empty());

    manager.handleAdminState("managed", 1);
    manager.addInterface(
        {.type = ARPHRD_ETHER, .idx = 1, .flags = 0, .name = "eth0"});
    EXPECT_NO_THROW(manager.vlan("eth0", 2));
    manager.addInterface(
        {.type = ARPHRD_ETHER,
         .idx = 0,
         .flags = 0,
         .name = "eth0.2",
         .parent_idx = 1,
         .vlan_id = 2});
    EXPECT_FALSE(manager.interfacesByIdx.contains(0u));
    manager.removeInterface(
        {.type = ARPHRD_ETHER, .idx = 0, .flags = 0, .name = "eth0.2"});
    EXPECT_TRUE(manager.interfaces.contains("eth0.2"));
}

} // namespace network
} // namespace phosphor
