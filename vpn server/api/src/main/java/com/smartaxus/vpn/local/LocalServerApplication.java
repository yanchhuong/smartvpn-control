package com.smartaxus.vpn.local;

import com.smartaxus.vpn.local.operator.Operator;
import org.springframework.boot.SpringApplication;
import org.springframework.boot.autoconfigure.SpringBootApplication;
import org.springframework.boot.context.properties.ConfigurationPropertiesScan;
import org.springframework.scheduling.annotation.EnableScheduling;

/**
 * Smart VPN: the Local Server API, installed by one company on its own server.
 *
 * <p>Started with an operator command as its first argument ({@code migrate}, {@code create-owner},
 * {@code reset-user}) it runs that command with the database owner's credentials and exits. Started
 * without one it serves the API with the limited database role and never changes the schema.
 */
@SpringBootApplication
@ConfigurationPropertiesScan
@EnableScheduling
public class LocalServerApplication {

    public static void main(String[] args) {
        if (args.length > 0 && Operator.isCommand(args[0])) {
            Operator.quietLogging();
            System.exit(Operator.run(args, System.getenv(), System.out, System.err));
        }
        SpringApplication.run(LocalServerApplication.class, args);
    }
}
