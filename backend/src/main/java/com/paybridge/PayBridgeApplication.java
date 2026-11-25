package com.paybridge;

import org.springframework.boot.SpringApplication;
import org.springframework.boot.autoconfigure.SpringBootApplication;

/**
 * PayBridge: a multi-merchant payment platform built as a Spring Modulith modular monolith.
 * Each direct sub-package is an application module; module boundaries are verified in CI.
 */
@SpringBootApplication
public class PayBridgeApplication {

    public static void main(String[] args) {
        SpringApplication.run(PayBridgeApplication.class, args);
    }
}
