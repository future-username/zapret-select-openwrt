include $(TOPDIR)/rules.mk

PKG_NAME:=luci-app-zapret-select
PKG_VERSION:=0.3.0
PKG_RELEASE:=4
PKG_MAINTAINER:=future-username

include $(INCLUDE_DIR)/package.mk

define Package/luci-app-zapret-select
  SECTION:=luci
  CATEGORY:=LuCI
  SUBMENU:=3. Applications
  TITLE:=Selective zapret2 traffic processing
  URL:=https://github.com/future-username/zapret-select-openwrt
  DEPENDS:=+luci-base +firewall4 +kmod-nft-queue +lua +libuci-lua +ucode-mod-fs +curl +ca-bundle
  PKGARCH:=all
endef

define Package/luci-app-zapret-select/description
  LuCI management for selective zapret2 traffic processing, isolated HTTP checks,
  Flowseal strategy imports and Forkop destination lists.
  Supply a compatible nfqws2 binary and the matching zapret2 Lua libraries.
endef

define Package/luci-app-zapret-select/conffiles
/etc/config/zapret_select
endef

define Build/Configure
endef

define Build/Compile
endef

define Package/luci-app-zapret-select/install
	$(CP) ./files/. $(1)/
	chmod 0600 $(1)/etc/config/zapret_select
	chmod 0755 $(1)/etc/init.d/zapret-select $(1)/etc/uci-defaults/90-zapret-select \
		$(1)/etc/uci-defaults/91-zapret-select-scope \
		$(1)/usr/libexec/rpcd/zapret-select $(1)/usr/share/zapret-select/ctl $(1)/usr/share/zapret-select/runner
endef

define Package/luci-app-zapret-select/postinst
#!/bin/sh
[ -z "$$IPKG_INSTROOT" ] || exit 0
/etc/init.d/rpcd reload
exit 0
endef

define Package/luci-app-zapret-select/prerm
#!/bin/sh
[ -z "$$IPKG_INSTROOT" ] || exit 0
if [ -f /etc/crontabs/root ]; then
	sed -i '\|^15 4 \* \* \* /usr/share/zapret-select/ctl daily # zapret-select$$|d' /etc/crontabs/root
	/etc/init.d/cron restart
fi
nft delete table inet zapret_select 2>/dev/null || true
nft delete table inet zapret_select_probe 2>/dev/null || true
exit 0
endef

$(eval $(call BuildPackage,luci-app-zapret-select))
