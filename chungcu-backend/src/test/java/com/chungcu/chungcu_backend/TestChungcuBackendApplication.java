package com.chungcu.chungcu_backend;

import org.springframework.boot.SpringApplication;

public class TestChungcuBackendApplication {

	public static void main(String[] args) {
		SpringApplication.from(ChungcuBackendApplication::main).with(TestcontainersConfiguration.class).run(args);
	}

}
