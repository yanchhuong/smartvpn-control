package com.smartaxus.vpn.local.config;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;

import java.time.Duration;
import java.util.List;

import org.junit.jupiter.api.Test;
import org.springframework.boot.env.YamlPropertySourceLoader;
import org.springframework.core.env.PropertySource;
import org.springframework.core.io.ClassPathResource;

/** Threat T-11: the Local Server's management API listens on the loopback address unless told otherwise. */
class ListenAddressCheckTest {

    @Test
    void theDefaultIsTheLoopbackAddressOnPort8090() throws Exception {
        List<PropertySource<?>> yml = new YamlPropertySourceLoader().load("application",
                new ClassPathResource("application.yml"));
        assertThat(yml).hasSize(1);
        assertThat(String.valueOf(yml.get(0).getProperty("server.address"))).isEqualTo("127.0.0.1");
        assertThat(String.valueOf(yml.get(0).getProperty("server.port"))).isEqualTo("8090");
        assertThat(String.valueOf(yml.get(0).getProperty("smartvpn.local.security.allow-all-addresses")))
                .isEqualTo("${SMARTVPN_ALLOW_ALL_ADDRESSES:false}");
    }

    @Test
    void emptyAndWildcardAddressesMeanEveryAddress() {
        for (String all : new String[] {null, "", "  ", "0.0.0.0", "::", "[::]", "0:0:0:0:0:0:0:0"}) {
            assertThat(ListenAddressCheck.listensOnAllAddresses(all)).as(String.valueOf(all)).isTrue();
        }
        for (String one : new String[] {"127.0.0.1", "::1", "192.168.1.20", "10.0.0.5", "fd12:3456::1",
                "dashboard.example.internal", "cafe"}) {
            assertThat(ListenAddressCheck.listensOnAllAddresses(one)).as(one).isFalse();
        }
    }

    @Test
    void everyAddressIsRefusedUnlessAllowedOnPurpose() {
        assertThatThrownBy(() -> check("0.0.0.0", false).afterPropertiesSet())
                .isInstanceOf(IllegalStateException.class).hasMessageContaining("T-11");
        assertThatThrownBy(() -> check("", false).afterPropertiesSet())
                .isInstanceOf(IllegalStateException.class).hasMessageContaining("not set");
        check("0.0.0.0", true).afterPropertiesSet(); // allowed: a warning, no refusal
        check("127.0.0.1", false).afterPropertiesSet();
        check("192.168.1.20", false).afterPropertiesSet();
    }

    private static ListenAddressCheck check(String address, boolean allow) {
        return new ListenAddressCheck(address, new LocalProperties(
                new LocalProperties.Security("unused", Duration.ofHours(12), 16384, allow), null, null));
    }
}
