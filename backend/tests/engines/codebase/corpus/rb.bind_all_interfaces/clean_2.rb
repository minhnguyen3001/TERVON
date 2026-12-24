# SYNTHETIC evaluation snippet for TERVON: invented code, not from any real project.

class Handler
  def serve(params)
    TCPServer.new('127.0.0.1', params[:port])
  end
end
