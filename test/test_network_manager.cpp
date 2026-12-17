#include "test_network_manager.hpp"

#include "config_parser.hpp"

#include <linux/if_addr.h>
#include <linux/rtnetlink.h>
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
using stdplus::operator""_ip;
using stdplus::operator""_sub;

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

TEST_F(TestNetworkManager, PreserveStaticIPAndGatewayWhenNICDisabled)
{
    EXPECT_CALL(manager.mockReload, schedule())
        .WillRepeatedly(testing::Return());

    manager.addInterface(
        {.type = ARPHRD_ETHER, .idx = 1, .flags = 0, .name = "eth0"});
    manager.handleAdminState("managed", 1);

    auto* eth0 = manager.interfaces.at("eth0").get();
    eth0->dhcp4(false);
    eth0->ipv6AcceptRA(false);
    eth0->ip(IP::Protocol::IPv4, "192.168.1.50", 24, "");
    eth0->ip(IP::Protocol::IPv6, "2001:db8::50", 64, "");
    eth0->defaultGateway("192.168.1.1");
    eth0->defaultGateway6("2001:db8::1");
    manager.addAddress({.ifidx = 1,
                        .ifaddr = "10.0.0.10/24"_sub,
                        .scope = RT_SCOPE_UNIVERSE,
                        .flags = IFA_F_NOPREFIXROUTE});
    ASSERT_TRUE(eth0->addrs.contains("192.168.1.50/24"_sub));
    ASSERT_TRUE(eth0->addrs.contains("2001:db8::50/64"_sub));
    ASSERT_TRUE(eth0->addrs.contains("10.0.0.10/24"_sub));

    EXPECT_FALSE(eth0->nicEnabled(false));

    manager.removeAddress({.ifidx = 1,
                           .ifaddr = "192.168.1.50/24"_sub,
                           .scope = RT_SCOPE_UNIVERSE,
                           .flags = IFA_F_PERMANENT});
    manager.removeAddress({.ifidx = 1,
                           .ifaddr = "2001:db8::50/64"_sub,
                           .scope = RT_SCOPE_UNIVERSE,
                           .flags = IFA_F_PERMANENT});
    manager.removeAddress({.ifidx = 1,
                           .ifaddr = "10.0.0.10/24"_sub,
                           .scope = RT_SCOPE_UNIVERSE,
                           .flags = IFA_F_NOPREFIXROUTE});
    manager.removeDefGw(1, "192.168.1.1"_ip);
    manager.removeDefGw(1, "2001:db8::1"_ip);

    EXPECT_THAT(eth0->addrs, UnorderedElementsAre(Key("192.168.1.50/24"_sub),
                                                  Key("2001:db8::50/64"_sub)));
    EXPECT_EQ(eth0->addrs.at("192.168.1.50/24"_sub)->origin(),
              IP::AddressOrigin::Static);
    EXPECT_EQ(eth0->addrs.at("2001:db8::50/64"_sub)->origin(),
              IP::AddressOrigin::Static);
    EXPECT_EQ(eth0->defaultGateway(), "192.168.1.1");
    EXPECT_EQ(eth0->defaultGateway6(), "2001:db8::1");

    EXPECT_TRUE(eth0->nicEnabled(true));

    config::Parser parser(config::pathForIntfConf(CaseTmpDir(), "eth0"));
    EXPECT_THAT(parser.map.getValueStrings("Network", "Address"),
                UnorderedElementsAre("192.168.1.50/24", "2001:db8::50/64"));
    EXPECT_THAT(parser.map.getValueStrings("Route", "Gateway"),
                UnorderedElementsAre("192.168.1.1", "2001:db8::1"));
    EXPECT_EQ(parser.map.getLastValueString("Link", "ActivationPolicy"),
              nullptr);
}

} // namespace network
} // namespace phosphor
