# SYNTHETIC evaluation snippet for TERVON: invented code, not from any real project.

class Handler
  def configure(config)
    config.middleware.insert_before 0, Rack::Cors do
      allow do
        origins 'https://app.example'
        resource '*', headers: :any, credentials: true
      end
    end
  end
end
