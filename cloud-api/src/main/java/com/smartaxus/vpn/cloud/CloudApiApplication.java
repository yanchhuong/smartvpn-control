package com.smartaxus.vpn.cloud;

import com.smartaxus.vpn.cloud.operator.Operator;
import org.springframework.boot.SpringApplication;
import org.springframework.boot.autoconfigure.SpringBootApplication;
import org.springframework.boot.context.properties.ConfigurationPropertiesScan;
import org.springframework.scheduling.annotation.EnableScheduling;

/**
 * Smart VPN: the Smart Axus Cloud API.
 *
 * <p>Started with an operator command as its first argument ({@code migrate}, {@code create-tenant}) it
 * runs that command with the database owner's credentials and exits. Started without one it serves the
 * API with the limited database role and never changes the schema.
 */
@SpringBootApplication
@ConfigurationPropertiesScan
@EnableScheduling
public class CloudApiApplication {

    public static void main(String[] args) {
        if (args.length > 0 && Operator.isCommand(args[0])) {
            Operator.quietLogging();
            System.exit(Operator.run(args, System.getenv(), System.out, System.err));
        }
        SpringApplication.run(CloudApiApplication.class, args);
    }
}
