# SYNTHETIC evaluation snippet for TERVON: invented code, not from any real project.

class Handler
  def configure(config)
    config.middleware.insert_before 0, Rack::Cors do
      allow do
        origins ENV.fetch('CORS_ORIGINS')
        resource '/public/*', headers: :any, methods: [:get]
      end
    end
  end
end
