package top.cdmking.websm2;

import org.junit.jupiter.api.Test;
import org.springframework.boot.test.context.SpringBootTest;
import top.cdmking.websm2.support.TestHome;

@SpringBootTest
class Websm2ApplicationTests {

	static {
		TestHome.ensure();
	}

	@Test
	void contextLoads() {
	}

}
