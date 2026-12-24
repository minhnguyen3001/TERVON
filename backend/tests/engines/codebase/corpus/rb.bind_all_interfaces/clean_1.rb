# SYNTHETIC evaluation snippet for TERVON: invented code, not from any real project.

class Handler
  def serve(params)
    set :bind, '127.0.0.1'
    set :port, params[:port]
  end
end
