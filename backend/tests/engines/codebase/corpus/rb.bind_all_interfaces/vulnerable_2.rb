# SYNTHETIC evaluation snippet for TERVON: invented code, not from any real project.

class Handler
  def serve(params)
    TCPServer.new('0.0.0.0', params[:port])
  end
end
