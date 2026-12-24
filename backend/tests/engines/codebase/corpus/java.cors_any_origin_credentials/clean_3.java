// SYNTHETIC evaluation snippet for TERVON: invented code, not from any real project.
import org.springframework.web.servlet.config.annotation.CorsRegistry;

class WebConfig {
    void addCorsMappings(CorsRegistry registry, String origin) {
        registry.addMapping("/api/**").allowedOrigins(origin).allowCredentials(true);
    }
}
