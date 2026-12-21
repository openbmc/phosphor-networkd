#include "ncsi_util.hpp"

#include <linux/ncsi.h>
#include <netlink/attr.h>
#include <netlink/genl/genl.h>
#include <netlink/msg.h>
#include <netlink/netlink.h>

#include <memory>

#include <gtest/gtest.h>

namespace phosphor::network::ncsi
{
namespace
{

using NlMsgPtr = std::unique_ptr<nl_msg, decltype(&nlmsg_free)>;

TEST(NcsiUtil, InfoCallbackMissingChannelList)
{
    NlMsgPtr msg(nlmsg_alloc(), &nlmsg_free);
    ASSERT_NE(msg, nullptr);
    ASSERT_NE(genlmsg_put(msg.get(), 0, 0, 1, 0, 0, NCSI_CMD_PKG_INFO, 0),
              nullptr);

    auto* pkgList = nla_nest_start(msg.get(), NCSI_ATTR_PACKAGE_LIST);
    ASSERT_NE(pkgList, nullptr);
    auto* pkg = nla_nest_start(msg.get(), NCSI_PKG_ATTR);
    ASSERT_NE(pkg, nullptr);
    ASSERT_EQ(nla_put_u32(msg.get(), NCSI_PKG_ATTR_ID, 2), 0);
    nla_nest_end(msg.get(), pkg);
    nla_nest_end(msg.get(), pkgList);

    InterfaceInfo info{};
    internal::infoCallBackContext ctx{.info = &info};
    EXPECT_EQ(internal::infoCallBack(msg.get(), &ctx),
              static_cast<int>(NL_STOP));
    ASSERT_EQ(info.packages.size(), 1u);
    EXPECT_EQ(info.packages[0].id, 2u);
    EXPECT_FALSE(info.packages[0].forced);
    EXPECT_TRUE(info.packages[0].channels.empty());
}

TEST(NcsiUtil, InfoCallbackNullContext)
{
    NlMsgPtr msg(nlmsg_alloc(), &nlmsg_free);
    ASSERT_NE(msg, nullptr);
    EXPECT_EQ(internal::infoCallBack(msg.get(), nullptr), -1);

    internal::infoCallBackContext ctx{.info = nullptr};
    EXPECT_EQ(internal::infoCallBack(msg.get(), &ctx), -1);
}

TEST(NcsiUtil, InfoCallbackTruncatedGenlMsg)
{
    NlMsgPtr msg(nlmsg_alloc(), &nlmsg_free);
    ASSERT_NE(msg, nullptr);
    nlmsg_hdr(msg.get())->nlmsg_len = NLMSG_HDRLEN;

    InterfaceInfo info{};
    internal::infoCallBackContext ctx{.info = &info};
    EXPECT_LT(internal::infoCallBack(msg.get(), &ctx), 0);
    EXPECT_TRUE(info.packages.empty());
}

} // namespace
} // namespace phosphor::network::ncsi
