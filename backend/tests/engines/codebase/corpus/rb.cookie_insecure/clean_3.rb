# SYNTHETIC evaluation snippet for TERVON: invented code, not from any real project.

class Handler
  def configure(config)
    config.session_store :cookie_store, key: '_app_session', secure: Rails.env.production?
  end
end
