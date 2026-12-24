# SYNTHETIC evaluation snippet for TERVON: invented code, not from any real project.

class Handler
  def serve(params)
    set :bind, '0.0.0.0'
    set :port, params[:port]
  end
end
