# SYNTHETIC evaluation snippet for TERVON: invented code, not from any real project.

class Handler
  def serve(app, params)
    Rack::Handler::WEBrick.run(app, Host: '0.0.0.0', Port: params[:port])
  end
end
